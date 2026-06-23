use std::{
    collections::BTreeMap,
    convert::Infallible,
    convert::TryFrom,
    env,
    path::Path as FsPath,
    path::PathBuf,
    process::Command,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use aws_config::BehaviorVersion;
use aws_sdk_s3::{
    Client as S3Client,
    config::{Builder as S3ConfigBuilder, Region},
    presigning::PresigningConfig,
};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, MatchedPath, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri},
    middleware::{self, Next},
    response::{
        IntoResponse, Response, Sse,
        sse::{Event, KeepAlive},
    },
    routing::{any, get, post},
};
use base64::{Engine as _, engine::general_purpose};
use centaur_session_core::ThreadKey;
use centaur_session_runtime::{
    ExecuteSessionInput, HarnessConflictPolicy, PersistentToolCallInput, SandboxRuntime,
    SessionRuntime,
};
use centaur_session_sqlx::PgSessionStore;
use centaur_telemetry::{
    PrometheusHandle, http_status_class, prometheus_handle, record_http_request_finished,
    record_http_request_started,
};
use centaur_workflows::{
    CreateWorkflowRunRequest, WorkflowRuntime, WorkflowWebhookAuth, WorkflowWebhookSpec,
    WorkflowWebhookTriggerKey,
};
use futures_util::{Stream, StreamExt};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::{Duration as TimeDuration, OffsetDateTime};
use tower_http::trace::TraceLayer;
use tracing::Span;
use uuid::Uuid;

use crate::{
    ApiError,
    tool_discovery::{DiscoveredTool, ToolDiscoveryConfig, discover_tool_catalog},
    types::{
        AppendMessagesRequest, AppendMessagesResponse, CreateSessionRequest, CreateSessionResponse,
        EmitWorkflowEventRequest, EventsQuery, ExecuteSessionRequest, ExecuteSessionResponse,
        ListWorkflowRunsQuery, OnHarnessConflict, SessionContextResponse, SessionSseEvent,
        SlackThreadContext, stream_error_sse,
    },
};

#[derive(Clone)]
pub struct AppState {
    initialized: Arc<RwLock<Option<AppRuntimeState>>>,
    metrics: PrometheusHandle,
}

#[derive(Clone)]
struct AppRuntimeState {
    runtime: SessionRuntime,
    workflows: Option<WorkflowRuntime>,
    pool: Option<PgPool>,
}

impl AppState {
    pub fn unready() -> Self {
        Self {
            initialized: Arc::new(RwLock::new(None)),
            metrics: prometheus_handle().expect("failed to initialize Prometheus metrics recorder"),
        }
    }

    pub fn ready(runtime: SessionRuntime, workflows: Option<WorkflowRuntime>) -> Self {
        Self::ready_with_pool(runtime, workflows, None)
    }

    pub fn ready_with_pool(
        runtime: SessionRuntime,
        workflows: Option<WorkflowRuntime>,
        pool: Option<PgPool>,
    ) -> Self {
        let state = Self::unready();
        state.mark_ready(runtime, workflows, pool);
        state
    }

    pub fn mark_ready(
        &self,
        runtime: SessionRuntime,
        workflows: Option<WorkflowRuntime>,
        pool: Option<PgPool>,
    ) {
        let mut initialized = self
            .initialized
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *initialized = Some(AppRuntimeState {
            runtime,
            workflows,
            pool,
        });
    }

    fn initialized(&self) -> Option<AppRuntimeState> {
        self.initialized
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn is_ready(&self) -> bool {
        self.initialized().is_some()
    }

    fn runtime(&self) -> Result<SessionRuntime, ApiError> {
        self.initialized()
            .map(|initialized| initialized.runtime)
            .ok_or_else(|| ApiError::ServiceUnavailable("api-rs is still starting".to_owned()))
    }

    fn workflows(&self) -> Result<WorkflowRuntime, ApiError> {
        let initialized = self
            .initialized()
            .ok_or_else(|| ApiError::ServiceUnavailable("api-rs is still starting".to_owned()))?;
        initialized
            .workflows
            .ok_or_else(|| ApiError::BadRequest("workflow runtime is not enabled".to_owned()))
    }

    fn pool(&self) -> Result<PgPool, ApiError> {
        let initialized = self
            .initialized()
            .ok_or_else(|| ApiError::ServiceUnavailable("api-rs is still starting".to_owned()))?;
        initialized.pool.ok_or_else(|| {
            ApiError::BadRequest("database-backed admin routes are not enabled".to_owned())
        })
    }
}

const MAX_WEBHOOK_BODY_BYTES: usize = 1024 * 1024;
const REDACTED_WEBHOOK_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-centaur-api-key",
    "x-hub-signature",
    "x-hub-signature-256",
    "x-slack-signature",
    "stripe-signature",
];

pub fn build_router_with_runtime(store: PgSessionStore, sandbox_runtime: SandboxRuntime) -> Router {
    let pool = store.pool().clone();
    build_router_with_app_state(AppState::ready_with_pool(
        SessionRuntime::new(store, sandbox_runtime),
        None,
        Some(pool),
    ))
}

pub fn build_router_with_session_runtime(runtime: SessionRuntime) -> Router {
    build_router_with_session_and_workflow_runtime(runtime, None)
}

pub fn build_router_with_session_and_workflow_runtime(
    runtime: SessionRuntime,
    workflows: Option<WorkflowRuntime>,
) -> Router {
    build_router_with_app_state(AppState::ready(runtime, workflows))
}

pub fn build_router_with_app_state(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/mcp", post(mcp_post).get(mcp_get))
        .route(
            "/.well-known/oauth-protected-resource",
            get(mcp_protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(mcp_protected_resource_metadata),
        )
        .route("/api/admin/mcp/tokens", post(create_mcp_token))
        .route("/api/slack/mcp/tokens", post(create_slack_mcp_token))
        .route(
            "/api/session/{thread_key}",
            post(create_or_get_session).get(get_session_context),
        )
        .route(
            "/api/session/{thread_key}/messages",
            post(append_messages).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/api/session/{thread_key}/execute",
            post(execute_session).layer(DefaultBodyLimit::disable()),
        )
        .route("/api/session/{thread_key}/events", get(stream_events))
        .route("/api/sandboxes/drain", post(drain_sandboxes))
        .route("/api/workflows/schedules", get(list_workflow_schedules))
        .route(
            "/api/workflows/runs",
            post(create_workflow_run).get(list_workflow_runs),
        )
        .route("/api/workflows/runs/{run_id}", get(get_workflow_run))
        .route(
            "/api/workflows/runs/{run_id}/cancel",
            post(cancel_workflow_run),
        )
        .route("/api/workflows/events", post(emit_workflow_event))
        .route(
            "/api/admin/slack/archive-imports",
            get(list_slack_archive_imports),
        )
        .route(
            "/api/admin/slack/archive-imports/presign",
            post(presign_slack_archive_import),
        )
        .route(
            "/api/admin/slack/archive-imports/{import_id}",
            get(get_slack_archive_import),
        )
        .route(
            "/api/admin/slack/archive-imports/{import_id}/start",
            post(start_slack_archive_import),
        )
        .route("/api/webhooks/{slug}", any(invoke_workflow_webhook))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(|request: &Request<Body>| {
                    let route = matched_route(request);
                    tracing::info_span!(
                        "centaur.api_rs.http_request",
                        "otel.kind" = "server",
                        "otel.status_code" = tracing::field::Empty,
                        "http.request.method" = request.method().as_str(),
                        "http.route" = route.as_str(),
                        "http.response.status_code" = tracing::field::Empty,
                    )
                })
                .on_request(())
                .on_response(|response: &Response, latency: Duration, span: &Span| {
                    let status = response.status();
                    span.record("http.response.status_code", status.as_u16());
                    span.record(
                        "otel.status_code",
                        if status.is_server_error() {
                            "ERROR"
                        } else {
                            "OK"
                        },
                    );

                    tracing::info!(
                        component = "api_server",
                        event = "http_request",
                        status = status.as_u16(),
                        status_class = http_status_class(status.as_u16()),
                        duration_ms = (latency.as_secs_f64() * 1000.0),
                        "http request completed"
                    );
                }),
        )
        .layer(middleware::from_fn(http_metrics))
        .with_state(state)
}

async fn healthz() -> Json<Value> {
    Json(json!({"ok": true}))
}

async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    if state.is_ready() {
        (StatusCode::OK, Json(json!({"ok": true, "ready": true})))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"ok": false, "ready": false, "error": "api-rs is still starting"})),
        )
    }
}

async fn metrics(State(state): State<AppState>) -> Response {
    (
        [("Content-Type", "text/plain; version=0.0.4; charset=utf-8")],
        Body::from(state.metrics.render()),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct CreateMcpTokenRequest {
    principal_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(default)]
    expires_in_seconds: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct CreateSlackMcpTokenRequest {
    user_id: String,
    #[serde(default)]
    team_id: Option<String>,
    #[serde(default)]
    user_name: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(default)]
    expires_in_seconds: Option<i64>,
}

#[derive(Debug, Serialize)]
struct CreateMcpTokenResponse {
    token: String,
    token_id: String,
    principal_id: String,
    name: String,
    scopes: Vec<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    expires_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
}

async fn create_slack_mcp_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreateSlackMcpTokenRequest>,
) -> Result<Json<CreateMcpTokenResponse>, ApiError> {
    verify_slackbot_token_issuer(&headers)?;
    let user_id = request.user_id.trim();
    if user_id.is_empty() {
        return Err(ApiError::BadRequest("user_id is required".to_owned()));
    }
    let display_name = first_non_empty([
        request.display_name.as_deref(),
        request.user_name.as_deref(),
        request.email.as_deref(),
        Some(user_id),
    ]);
    let principal_id = state
        .runtime()?
        .register_slack_user_principal(request.team_id.as_deref(), user_id, display_name.as_deref())
        .await?;
    let name = format!(
        "Slack MCP token for {}",
        display_name.unwrap_or_else(|| user_id.to_owned())
    );
    let scopes = normalize_mcp_scopes(request.scopes);
    let expires_at = mcp_token_expiration(request.expires_in_seconds)?;
    let token = PgSessionStore::new(db_pool(&state)?)
        .create_mcp_token(&principal_id, &name, &scopes, expires_at)
        .await?;

    Ok(Json(CreateMcpTokenResponse {
        token: token.token,
        token_id: token.token_id,
        principal_id: token.principal_id,
        name: token.name,
        scopes: token.scopes,
        expires_at: token.expires_at,
        created_at: token.created_at,
    }))
}

async fn create_mcp_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreateMcpTokenRequest>,
) -> Result<Json<CreateMcpTokenResponse>, ApiError> {
    verify_mcp_token_issuer(&headers)?;
    let principal_id = request.principal_id.trim();
    if principal_id.is_empty() {
        return Err(ApiError::BadRequest("principal_id is required".to_owned()));
    }
    let name = request
        .name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("Centaur MCP token");
    let scopes = normalize_mcp_scopes(request.scopes);
    let expires_at = mcp_token_expiration(request.expires_in_seconds)?;
    let token = PgSessionStore::new(db_pool(&state)?)
        .create_mcp_token(principal_id, name, &scopes, expires_at)
        .await?;

    Ok(Json(CreateMcpTokenResponse {
        token: token.token,
        token_id: token.token_id,
        principal_id: token.principal_id,
        name: token.name,
        scopes: token.scopes,
        expires_at: token.expires_at,
        created_at: token.created_at,
    }))
}

fn first_non_empty<'a>(values: impl IntoIterator<Item = Option<&'a str>>) -> Option<String> {
    values
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

fn normalize_mcp_scopes(scopes: Option<Vec<String>>) -> Vec<String> {
    let mut scopes = scopes
        .unwrap_or_else(|| vec!["mcp:tools".to_owned()])
        .into_iter()
        .map(|scope| scope.trim().to_owned())
        .filter(|scope| !scope.is_empty())
        .collect::<Vec<_>>();
    scopes.sort();
    scopes.dedup();
    if scopes.is_empty() {
        scopes.push("mcp:tools".to_owned());
    }
    scopes
}

fn mcp_token_expiration(
    expires_in_seconds: Option<i64>,
) -> Result<Option<OffsetDateTime>, ApiError> {
    const DEFAULT_MCP_TOKEN_TTL_SECONDS: i64 = 90 * 24 * 60 * 60;
    let seconds = expires_in_seconds.unwrap_or(DEFAULT_MCP_TOKEN_TTL_SECONDS);
    if seconds == 0 {
        return Ok(None);
    }
    if seconds < 0 {
        return Err(ApiError::BadRequest(
            "expires_in_seconds must be non-negative".to_owned(),
        ));
    }
    Ok(Some(
        OffsetDateTime::now_utc() + TimeDuration::seconds(seconds),
    ))
}

fn verify_mcp_token_issuer(headers: &HeaderMap) -> Result<(), ApiError> {
    verify_env_bearer(headers, "CENTAUR_MCP_ADMIN_BEARER", "MCP token issuer")
}

fn verify_slackbot_token_issuer(headers: &HeaderMap) -> Result<(), ApiError> {
    verify_env_bearer(headers, "SLACKBOT_API_KEY", "Slackbot MCP token issuer")
}

fn verify_env_bearer(
    headers: &HeaderMap,
    env_name: &str,
    issuer_name: &str,
) -> Result<(), ApiError> {
    let expected = env::var(env_name)
        .map_err(|_| ApiError::ServiceUnavailable(format!("{issuer_name} is not configured")))?
        .trim()
        .to_owned();
    if expected.is_empty() {
        return Err(ApiError::ServiceUnavailable(format!(
            "{issuer_name} is not configured"
        )));
    }
    let actual = bearer_token(headers)
        .ok_or_else(|| ApiError::Unauthorized("missing bearer token".to_owned()))?;
    if constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
        Ok(())
    } else {
        Err(ApiError::Unauthorized("invalid bearer token".to_owned()))
    }
}

async fn mcp_get() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(json!({
            "ok": false,
            "error": "MCP Streamable HTTP requests must use POST for this endpoint",
        })),
    )
        .into_response()
}

async fn mcp_protected_resource_metadata(headers: HeaderMap) -> Json<Value> {
    let origin = request_origin(&headers);
    Json(json!({
        "resource": format!("{origin}/mcp"),
        "authorization_servers": [origin],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:tools"],
    }))
}

#[derive(Debug, Deserialize)]
struct McpJsonRpcRequest {
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Deserialize)]
struct McpToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Value,
}

#[derive(Debug, Deserialize)]
struct CentaurToolMcpArguments {
    method: String,
    #[serde(default)]
    arguments: Value,
}

async fn mcp_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<McpJsonRpcRequest>,
) -> Result<Response, ApiError> {
    let Some(principal) = authenticate_mcp_bearer(&state, &headers).await? else {
        return Ok(mcp_unauthorized(&headers));
    };
    if request.jsonrpc.as_deref().unwrap_or("2.0") != "2.0" {
        return Ok(mcp_json_error(
            request.id.unwrap_or(Value::Null),
            -32600,
            "invalid JSON-RPC version",
        ));
    }
    let Some(id) = request.id.clone() else {
        return Ok(StatusCode::NO_CONTENT.into_response());
    };

    let result = match request.method.as_str() {
        "initialize" => json!({
            "protocolVersion": requested_mcp_protocol_version(&request.params),
            "capabilities": {
                "tools": {
                    "listChanged": false,
                },
            },
            "serverInfo": {
                "name": "centaur",
                "version": env!("CARGO_PKG_VERSION"),
            },
        }),
        "ping" => json!({}),
        "tools/list" => {
            ensure_mcp_scope(&principal.scopes, "mcp:tools")?;
            let mut tools = vec![mcp_whoami_tool()];
            tools.extend(mcp_centaur_tool_entries()?);
            json!({
                "tools": tools,
            })
        }
        "tools/call" => {
            ensure_mcp_scope(&principal.scopes, "mcp:tools")?;
            let params = serde_json::from_value::<McpToolCallParams>(request.params.clone())
                .map_err(|error| ApiError::BadRequest(error.to_string()))?;
            if params.name == "centaur_whoami" {
                mcp_whoami_result(&principal, params.arguments)?
            } else {
                let Some(tool) = mcp_find_centaur_tool(&params.name)? else {
                    return Ok(mcp_json_error(id, -32602, "unknown tool"));
                };
                mcp_centaur_tool_result(&state, &principal, tool, params.arguments).await?
            }
        }
        _ => return Ok(mcp_json_error(id, -32601, "method not found")),
    };

    Ok(Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    }))
    .into_response())
}

fn mcp_whoami_tool() -> Value {
    json!({
        "name": "centaur_whoami",
        "description": "Show the authenticated Centaur MCP principal and token metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": false,
        },
    })
}

fn mcp_centaur_tool_entries() -> Result<Vec<Value>, ApiError> {
    let mut entries = Vec::new();
    for tool in mcp_centaur_tool_catalog()? {
        let mut description = tool
            .description
            .clone()
            .unwrap_or_else(|| format!("Centaur tool package {}", tool.package));
        if tool.requires_proxy {
            description.push_str(
                " This tool declares required secrets; remote MCP execution needs the per-principal tool runner.",
            );
        }
        entries.push(json!({
            "name": tool.name,
            "description": description,
            "inputSchema": {
                "type": "object",
                "required": ["method"],
                "properties": {
                    "method": {
                        "type": "string",
                        "description": "Public method on the tool client to call.",
                    },
                    "arguments": {
                        "type": "object",
                        "description": "Keyword arguments passed to the selected method.",
                        "additionalProperties": true,
                    },
                },
                "additionalProperties": false,
            },
        }));
    }
    Ok(entries)
}

fn mcp_centaur_tool_catalog() -> Result<Vec<DiscoveredTool>, ApiError> {
    let dirs = ToolDiscoveryConfig {
        tool_dirs: env::var("TOOL_DIRS").ok(),
        tools_path: env::var("TOOLS_PATH").ok().map(PathBuf::from),
        tools_overlay_path: env::var("TOOLS_OVERLAY_PATH").ok().map(PathBuf::from),
        plugins_dir: env::var("PLUGINS_DIR").ok().map(PathBuf::from),
        tools_config: env::var("TOOLS_CONFIG").ok().map(PathBuf::from),
    }
    .resolve_tool_dirs()
    .map_err(|error| ApiError::Internal(error.to_string()))?;
    Ok(discover_tool_catalog(&dirs)
        .map_err(|error| ApiError::Internal(error.to_string()))?
        .tools)
}

fn mcp_find_centaur_tool(name: &str) -> Result<Option<DiscoveredTool>, ApiError> {
    Ok(mcp_centaur_tool_catalog()?
        .into_iter()
        .find(|tool| tool.name == name))
}

fn mcp_whoami_result(
    principal: &centaur_session_sqlx::McpTokenPrincipal,
    arguments: Value,
) -> Result<Value, ApiError> {
    if !arguments.is_null() && !arguments.as_object().is_some_and(serde_json::Map::is_empty) {
        return Err(ApiError::BadRequest(
            "centaur_whoami does not accept arguments".to_owned(),
        ));
    }
    Ok(mcp_text_result(
        serde_json::to_string_pretty(&json!({
            "principal_id": principal.principal_id,
            "token_id": principal.token_id,
            "token_name": principal.name,
            "scopes": principal.scopes,
            "expires_at": principal
                .expires_at
                .map(|value| value.format(&time::format_description::well_known::Rfc3339))
                .transpose()
                .map_err(|error| ApiError::Internal(error.to_string()))?,
        }))?,
        false,
    ))
}

async fn mcp_centaur_tool_result(
    state: &AppState,
    principal: &centaur_session_sqlx::McpTokenPrincipal,
    tool: DiscoveredTool,
    arguments: Value,
) -> Result<Value, ApiError> {
    let params = serde_json::from_value::<CentaurToolMcpArguments>(arguments)
        .map_err(|error| ApiError::BadRequest(error.to_string()))?;
    if params.method.trim().is_empty() {
        return Err(ApiError::BadRequest("method is required".to_owned()));
    }
    let method = params.method.trim().to_owned();
    if tool.requires_proxy {
        return run_persistent_centaur_tool(
            state.runtime()?,
            principal,
            &tool,
            &method,
            params.arguments,
        )
        .await;
    }
    let output = tokio::task::spawn_blocking(move || {
        run_local_centaur_tool(&tool, &method, params.arguments)
    })
    .await
    .map_err(|error| ApiError::Internal(error.to_string()))?;
    match output {
        Ok(value) => Ok(mcp_text_result(
            serde_json::to_string_pretty(&value)?,
            false,
        )),
        Err(error) => Ok(mcp_text_result(error, true)),
    }
}

async fn run_persistent_centaur_tool(
    runtime: SessionRuntime,
    principal: &centaur_session_sqlx::McpTokenPrincipal,
    tool: &DiscoveredTool,
    method: &str,
    arguments: Value,
) -> Result<Value, ApiError> {
    let output = runtime
        .run_persistent_tool_call(PersistentToolCallInput {
            principal_id: principal.principal_id.clone(),
            token_id: Some(principal.token_id.clone()),
            tool_name: tool.name.clone(),
            method: method.to_owned(),
            arguments,
            timeout: Duration::from_secs(120),
        })
        .await?;
    if output.timed_out {
        return Ok(mcp_text_result(
            format!(
                "centaur tool {}.{method} timed out in sandbox {}: {}",
                tool.name, output.sandbox_id, output.stderr
            ),
            true,
        ));
    }
    if output.exit_status != Some(0) {
        let detail = if output.stderr.is_empty() {
            output.stdout.trim().to_owned()
        } else {
            output.stderr.trim().to_owned()
        };
        return Ok(mcp_text_result(
            format!(
                "centaur tool {}.{method} failed in sandbox {} with status {:?}: {detail}",
                tool.name, output.sandbox_id, output.exit_status
            ),
            true,
        ));
    }
    let stdout = output.stdout.trim();
    if stdout.is_empty() {
        return Ok(mcp_text_result("null".to_owned(), false));
    }
    match serde_json::from_str::<Value>(stdout) {
        Ok(value) => Ok(mcp_text_result(
            serde_json::to_string_pretty(&value)?,
            false,
        )),
        Err(error) => Ok(mcp_text_result(
            format!(
                "centaur tool {}.{method} returned non-json output in sandbox {}: {error}: {stdout}",
                tool.name, output.sandbox_id
            ),
            true,
        )),
    }
}

fn mcp_text_result(text: String, is_error: bool) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": text,
            },
        ],
        "isError": is_error,
    })
}

const LOCAL_TOOL_CALL_RUNNER: &str = r#"
import asyncio
import importlib
import importlib.util
import inspect
import json
from pathlib import Path
import sys

project_dir = Path(sys.argv[1])
client_module = sys.argv[2]
method = sys.argv[3]
payload = json.loads(sys.argv[4])

module_path = project_dir / client_module
package_name = project_dir.name.replace("-", "_")
if (project_dir / "__init__.py").is_file() and package_name.isidentifier() and module_path.suffix == ".py":
    parent = str(project_dir.parent)
    if parent not in sys.path:
        sys.path.insert(0, parent)
    module = importlib.import_module(f"{package_name}.{module_path.stem}")
else:
    spec = importlib.util.spec_from_file_location("_centaur_tool_client", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load client module from {module_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)

target = getattr(module, method, None)
if target is None and hasattr(module, "_client"):
    target = getattr(module._client(), method, None)
if target is None:
    raise RuntimeError(f"tool has no method {method}")

if isinstance(payload, dict):
    result = target(**payload)
elif payload is None:
    result = target()
else:
    result = target(payload)
if inspect.isawaitable(result):
    result = asyncio.run(result)
print(json.dumps(result, default=str, separators=(",", ":")))
"#;

fn run_local_centaur_tool(
    tool: &DiscoveredTool,
    method: &str,
    arguments: Value,
) -> Result<Value, String> {
    let payload = serde_json::to_string(&arguments).map_err(|error| error.to_string())?;
    let pythonpath = env::var("PYTHONPATH").unwrap_or_else(|_| "/app".to_owned());
    let output = Command::new("/usr/bin/timeout")
        .arg("60s")
        .arg("/usr/local/bin/uvx")
        .arg("--from")
        .arg(&tool.project_dir)
        .arg("python")
        .arg("-c")
        .arg(LOCAL_TOOL_CALL_RUNNER)
        .arg(&tool.project_dir)
        .arg(&tool.client_module)
        .arg(method)
        .arg(payload)
        .env_clear()
        .env("HOME", "/tmp/centaur-mcp-tool")
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("PYTHONPATH", pythonpath)
        .env("UV_CACHE_DIR", "/tmp/centaur-mcp-uv-cache")
        .output()
        .map_err(|error| format!("failed to start local tool runner: {error}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if !output.status.success() {
        let detail = if stderr.is_empty() { stdout } else { stderr };
        return Err(format!(
            "centaur tool {}.{method} failed with status {}: {detail}",
            tool.name, output.status
        ));
    }
    if stdout.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&stdout).map_err(|error| {
        format!(
            "centaur tool {}.{method} returned non-json output: {error}: {stdout}",
            tool.name
        )
    })
}

async fn authenticate_mcp_bearer(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<centaur_session_sqlx::McpTokenPrincipal>, ApiError> {
    let Some(token) = bearer_token(headers) else {
        return Ok(None);
    };
    PgSessionStore::new(db_pool(state)?)
        .authenticate_mcp_token(&token)
        .await
        .map_err(ApiError::from)
}

fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let value = header_value(headers, "Authorization")?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
        .unwrap_or(value.as_str())
        .trim();
    (!token.is_empty()).then(|| token.to_owned())
}

fn ensure_mcp_scope(scopes: &[String], required: &str) -> Result<(), ApiError> {
    if scopes
        .iter()
        .any(|scope| scope == "*" || scope == required || scope == "mcp:*")
    {
        Ok(())
    } else {
        Err(ApiError::Forbidden(format!(
            "missing required scope {required}"
        )))
    }
}

fn requested_mcp_protocol_version(params: &Value) -> &'static str {
    const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";
    match params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .filter(|version| !version.trim().is_empty())
    {
        Some("2025-11-25") => "2025-11-25",
        Some("2025-06-18") => "2025-06-18",
        Some("2025-03-26") => "2025-03-26",
        _ => DEFAULT_PROTOCOL_VERSION,
    }
}

fn mcp_json_error(id: Value, code: i64, message: &str) -> Response {
    Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        },
    }))
    .into_response()
}

fn mcp_unauthorized(headers: &HeaderMap) -> Response {
    let metadata = format!(
        "{}/.well-known/oauth-protected-resource",
        request_origin(headers)
    );
    let challenge = format!(r#"Bearer resource_metadata="{metadata}", scope="mcp:tools""#);
    let mut response = (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "ok": false,
            "error": "missing or invalid MCP bearer token",
        })),
    )
        .into_response();
    if let Ok(value) = HeaderValue::from_str(&challenge) {
        response.headers_mut().insert("WWW-Authenticate", value);
    }
    response
}

fn request_origin(headers: &HeaderMap) -> String {
    if let Ok(public_url) = env::var("CENTAUR_MCP_PUBLIC_URL") {
        let public_url = public_url.trim().trim_end_matches('/');
        if !public_url.is_empty() {
            return public_url.to_owned();
        }
    }
    let proto = header_value(headers, "X-Forwarded-Proto").unwrap_or_else(|| "http".to_owned());
    let host = header_value(headers, "X-Forwarded-Host")
        .or_else(|| header_value(headers, "Host"))
        .unwrap_or_else(|| "127.0.0.1:8080".to_owned());
    format!("{}://{}", proto.trim(), host.trim())
}

async fn http_metrics(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let route = matched_route(&req);

    if route == "/metrics" {
        return next.run(req).await;
    }

    let start = Instant::now();
    record_http_request_started();
    let response = next.run(req).await;
    let status = response.status();
    let duration = start.elapsed();
    record_http_request_finished(method.as_str(), route.as_str(), status.as_u16(), duration);

    response
}

fn matched_route<B>(request: &Request<B>) -> String {
    request
        .extensions()
        .get::<MatchedPath>()
        .map(|path| path.as_str().to_owned())
        .unwrap_or_else(|| "__unmatched__".to_owned())
}

async fn create_or_get_session(
    State(state): State<AppState>,
    Path(raw_thread_key): Path<String>,
    Json(request): Json<CreateSessionRequest>,
) -> Result<Json<CreateSessionResponse>, ApiError> {
    let thread_key = ThreadKey::try_from(raw_thread_key)?;
    let on_harness_conflict = match request.on_harness_conflict {
        Some(OnHarnessConflict::Restart) => HarnessConflictPolicy::Restart,
        Some(OnHarnessConflict::Reject) | None => HarnessConflictPolicy::Reject,
    };
    let outcome = state
        .runtime()?
        .create_or_get_session(
            &thread_key,
            &request.harness_type,
            request.persona_id.as_deref(),
            request.metadata,
            on_harness_conflict,
        )
        .await?;
    Ok(Json(CreateSessionResponse {
        session: outcome.session,
        harness_switched: outcome.harness_switched,
    }))
}

async fn get_session_context(
    State(state): State<AppState>,
    Path(raw_thread_key): Path<String>,
) -> Result<Json<SessionContextResponse>, ApiError> {
    let _runtime = state.runtime()?;
    let thread_key = ThreadKey::try_from(raw_thread_key)?;
    Ok(Json(SessionContextResponse {
        slack: slack_thread_context(&thread_key),
        thread_key,
    }))
}

fn slack_thread_context(thread_key: &ThreadKey) -> Option<SlackThreadContext> {
    let parts = thread_key.as_str().split(':').collect::<Vec<_>>();
    let (channel_id, thread_ts) = match parts.as_slice() {
        ["slack", channel_id, thread_ts] => (*channel_id, *thread_ts),
        ["slack", _team_id, channel_id, thread_ts] => (*channel_id, *thread_ts),
        [channel_id, thread_ts] if is_slack_conversation_id(channel_id) => {
            (*channel_id, *thread_ts)
        }
        _ => return None,
    };
    if channel_id.is_empty() || thread_ts.is_empty() {
        return None;
    }
    Some(SlackThreadContext {
        channel_id: channel_id.to_owned(),
        thread_ts: thread_ts.to_owned(),
    })
}

fn is_slack_conversation_id(value: &str) -> bool {
    matches!(value.as_bytes().first(), Some(b'C' | b'D' | b'G'))
}

async fn append_messages(
    State(state): State<AppState>,
    Path(raw_thread_key): Path<String>,
    Json(request): Json<AppendMessagesRequest>,
) -> Result<Json<AppendMessagesResponse>, ApiError> {
    let thread_key = ThreadKey::try_from(raw_thread_key)?;
    let message_ids = state
        .runtime()?
        .append_messages(&thread_key, &request.messages)
        .await?;
    Ok(Json(AppendMessagesResponse {
        ok: true,
        message_ids,
    }))
}

async fn execute_session(
    State(state): State<AppState>,
    Path(raw_thread_key): Path<String>,
    Json(request): Json<ExecuteSessionRequest>,
) -> Result<Json<ExecuteSessionResponse>, ApiError> {
    let thread_key = ThreadKey::try_from(raw_thread_key)?;
    let execution = state
        .runtime()?
        .execute_session(
            &thread_key,
            ExecuteSessionInput {
                idempotency_key: request.idempotency_key,
                metadata: request.metadata,
                input_lines: request.input_lines,
                idle_timeout_ms: request.idle_timeout_ms,
                max_duration_ms: request.max_duration_ms,
            },
        )
        .await?;
    Ok(Json(ExecuteSessionResponse {
        ok: true,
        execution_id: execution.execution_id,
        thread_key: execution.thread_key,
        status: execution.status.to_string(),
    }))
}

async fn drain_sandboxes(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let report = state.runtime()?.drain().await?;
    let failed = report
        .failed
        .iter()
        .map(|failure| json!({ "sandbox_id": failure.sandbox_id, "error": failure.error }))
        .collect::<Vec<_>>();
    Ok(Json(json!({
        "ok": report.failed.is_empty(),
        "stopped_count": report.stopped.len(),
        "stopped": report.stopped,
        "failed": failed,
    })))
}

async fn stream_events(
    State(state): State<AppState>,
    Path(raw_thread_key): Path<String>,
    Query(query): Query<EventsQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let thread_key = ThreadKey::try_from(raw_thread_key)?;
    let events = state
        .runtime()?
        .stream_events(
            &thread_key,
            query.after_event_id.unwrap_or(0),
            query.execution_id.as_deref(),
        )
        .await?;
    let stream = events.map(move |result| {
        // Stream failures are server-side faults: log the details, send the
        // client an opaque stream-error event.
        let opaque = |error: &dyn std::error::Error| {
            tracing::error!(
                thread_key = %thread_key,
                error = %crate::error::error_chain(error),
                "session event stream failed"
            );
            stream_error_sse("event stream failed")
        };
        let sse = match result {
            Ok(event) => SessionSseEvent::try_from(event)
                .map(Event::from)
                .unwrap_or_else(|error| opaque(&error)),
            Err(error) => opaque(&error),
        };
        Ok(sse)
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[derive(Debug, Deserialize)]
struct PresignSlackArchiveImportRequest {
    workspace_id: String,
    filename: String,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    created_by: Option<String>,
    #[serde(default)]
    metadata: Value,
}

#[derive(Debug, Deserialize)]
struct ListSlackArchiveImportsQuery {
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    workspace_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct SlackArchiveImportResponse {
    import_id: String,
    workspace_id: String,
    mode: String,
    archive_uri: String,
    object_bucket: String,
    object_key: String,
    original_filename: String,
    content_type: String,
    file_size_bytes: Option<i64>,
    sha256: Option<String>,
    status: String,
    workflow_run_id: Option<String>,
    workflow_task_id: Option<String>,
    channels_imported: i32,
    users_imported: i32,
    messages_imported: i32,
    error_text: String,
    created_by: String,
    #[serde(with = "time::serde::rfc3339::option")]
    uploaded_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    started_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    finished_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    upload_url_expires_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    updated_at: OffsetDateTime,
    metadata: Value,
}

#[derive(Debug, sqlx::FromRow)]
struct SlackArchiveImportRow {
    import_id: String,
    workspace_id: String,
    mode: String,
    archive_uri: String,
    object_bucket: String,
    object_key: String,
    original_filename: String,
    content_type: String,
    file_size_bytes: Option<i64>,
    sha256: Option<String>,
    status: String,
    workflow_run_id: Option<String>,
    workflow_task_id: Option<String>,
    channels_imported: i32,
    users_imported: i32,
    messages_imported: i32,
    error_text: String,
    created_by: String,
    uploaded_at: Option<OffsetDateTime>,
    started_at: Option<OffsetDateTime>,
    finished_at: Option<OffsetDateTime>,
    upload_url_expires_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    metadata: Value,
}

const SLACK_ARCHIVE_IMPORT_COLUMNS: &str = "import_id, workspace_id, mode, archive_uri, \
object_bucket, object_key, original_filename, content_type, file_size_bytes, sha256, status, \
workflow_run_id, workflow_task_id, channels_imported, users_imported, messages_imported, \
error_text, created_by, uploaded_at, started_at, finished_at, upload_url_expires_at, created_at, \
updated_at, metadata";

impl From<SlackArchiveImportRow> for SlackArchiveImportResponse {
    fn from(row: SlackArchiveImportRow) -> Self {
        Self {
            import_id: row.import_id,
            workspace_id: row.workspace_id,
            mode: row.mode,
            archive_uri: row.archive_uri,
            object_bucket: row.object_bucket,
            object_key: row.object_key,
            original_filename: row.original_filename,
            content_type: row.content_type,
            file_size_bytes: row.file_size_bytes,
            sha256: row.sha256,
            status: row.status,
            workflow_run_id: row.workflow_run_id,
            workflow_task_id: row.workflow_task_id,
            channels_imported: row.channels_imported,
            users_imported: row.users_imported,
            messages_imported: row.messages_imported,
            error_text: row.error_text,
            created_by: row.created_by,
            uploaded_at: row.uploaded_at,
            started_at: row.started_at,
            finished_at: row.finished_at,
            upload_url_expires_at: row.upload_url_expires_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
            metadata: row.metadata,
        }
    }
}

#[derive(Clone, Debug)]
struct SlackArchiveUploadConfig {
    bucket: String,
    prefix: String,
    region: Option<String>,
    endpoint: Option<String>,
    presign_ttl: Duration,
}

async fn list_slack_archive_imports(
    State(state): State<AppState>,
    Query(query): Query<ListSlackArchiveImportsQuery>,
) -> Result<Json<Value>, ApiError> {
    let pool = db_pool(&state)?;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let sql = format!(
        "SELECT {SLACK_ARCHIVE_IMPORT_COLUMNS} FROM slack_archive_imports \
         WHERE ($1::text IS NULL OR status = $1) \
         AND ($2::text IS NULL OR workspace_id = $2) \
         ORDER BY created_at DESC LIMIT $3"
    );
    let rows = sqlx::query_as::<_, SlackArchiveImportRow>(&sql)
        .bind(query.status.as_deref().filter(|value| !value.is_empty()))
        .bind(
            query
                .workspace_id
                .as_deref()
                .filter(|value| !value.is_empty()),
        )
        .bind(limit)
        .fetch_all(&pool)
        .await?;
    let imports = rows
        .into_iter()
        .map(SlackArchiveImportResponse::from)
        .collect::<Vec<_>>();
    Ok(Json(json!({ "ok": true, "imports": imports })))
}

async fn get_slack_archive_import(
    State(state): State<AppState>,
    Path(import_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let pool = db_pool(&state)?;
    let import = load_slack_archive_import(&pool, &import_id).await?;
    Ok(Json(
        json!({ "ok": true, "import": SlackArchiveImportResponse::from(import) }),
    ))
}

async fn presign_slack_archive_import(
    State(state): State<AppState>,
    Json(request): Json<PresignSlackArchiveImportRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let pool = db_pool(&state)?;
    let config = slack_archive_upload_config()?;
    let workspace_id = clean_identifier(&request.workspace_id, "workspace_id")?;
    let filename = sanitize_filename(&request.filename)?;
    let content_type = request
        .content_type
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("application/zip")
        .to_owned();
    if !matches!(
        content_type.as_str(),
        "application/zip" | "application/x-zip-compressed"
    ) {
        return Err(ApiError::BadRequest(
            "content_type must be application/zip".to_owned(),
        ));
    }
    let import_id = prefixed_id("sai");
    let object_key = slack_archive_object_key(&config.prefix, &workspace_id, &import_id, &filename);
    let archive_uri = format!("s3://{}/{}", config.bucket, object_key);
    let upload_url = presign_s3_put_url(&config, &object_key, &content_type).await?;
    let expires_at = OffsetDateTime::now_utc() + config.presign_ttl;
    let metadata = if request.metadata.is_object() {
        request.metadata
    } else {
        json!({})
    };

    let sql = format!(
        "INSERT INTO slack_archive_imports (\
         import_id, workspace_id, mode, archive_uri, object_bucket, object_key, \
         original_filename, content_type, status, created_by, upload_url_expires_at, metadata\
         ) VALUES ($1, $2, 'public_channels', $3, $4, $5, $6, $7, \
         'upload_pending', $8, $9, $10::jsonb) \
         RETURNING {SLACK_ARCHIVE_IMPORT_COLUMNS}"
    );
    let row = sqlx::query_as::<_, SlackArchiveImportRow>(&sql)
        .bind(&import_id)
        .bind(&workspace_id)
        .bind(&archive_uri)
        .bind(&config.bucket)
        .bind(&object_key)
        .bind(&filename)
        .bind(&content_type)
        .bind(request.created_by.as_deref().unwrap_or(""))
        .bind(expires_at)
        .bind(metadata)
        .fetch_one(&pool)
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "ok": true,
            "import": SlackArchiveImportResponse::from(row),
            "upload": {
                "archive_uri": archive_uri,
                "upload_url": upload_url,
                "expires_at": expires_at,
            }
        })),
    ))
}

async fn start_slack_archive_import(
    State(state): State<AppState>,
    Path(import_id): Path<String>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let pool = db_pool(&state)?;
    let import = load_slack_archive_import(&pool, &import_id).await?;
    if !matches!(import.status.as_str(), "upload_pending" | "failed") {
        return Err(ApiError::BadRequest(format!(
            "archive upload cannot be confirmed from status {}",
            import.status
        )));
    }
    let config = slack_archive_upload_config()?;
    if import.object_bucket != config.bucket {
        return Err(ApiError::BadRequest(
            "archive import bucket no longer matches configured bucket".to_owned(),
        ));
    }
    let head = head_s3_object(&config, &import.object_key).await?;
    let sql = format!(
        "UPDATE slack_archive_imports SET \
         status = 'uploaded', \
         file_size_bytes = $2, \
         sha256 = COALESCE(sha256, $3), \
         uploaded_at = COALESCE(uploaded_at, NOW()), \
         error_text = '', \
         updated_at = NOW() \
         WHERE import_id = $1 \
         RETURNING {SLACK_ARCHIVE_IMPORT_COLUMNS}"
    );
    let row = sqlx::query_as::<_, SlackArchiveImportRow>(&sql)
        .bind(&import.import_id)
        .bind(head.size_bytes)
        .bind(head.sha256)
        .fetch_one(&pool)
        .await?;

    Ok((
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "import": SlackArchiveImportResponse::from(row),
            "ingestion": {
                "status": "not_started",
                "reason": "archive ingestion workflow is out of scope for this API-only change"
            }
        })),
    ))
}

async fn create_workflow_run(
    State(state): State<AppState>,
    Json(request): Json<CreateWorkflowRunRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let workflows = workflow_runtime(&state)?;
    let run = workflows.create_run(request).await?;
    Ok(Json(serde_json::to_value(run)?))
}

async fn list_workflow_runs(
    State(state): State<AppState>,
    Query(query): Query<ListWorkflowRunsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let workflows = workflow_runtime(&state)?;
    let runs = workflows.list_runs(query.limit.unwrap_or(50)).await?;
    Ok(Json(json!({ "ok": true, "runs": runs })))
}

async fn list_workflow_schedules(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let workflows = workflow_runtime(&state)?;
    let schedules = workflows.list_schedules();
    Ok(Json(json!({ "ok": true, "schedules": schedules })))
}

async fn get_workflow_run(
    State(state): State<AppState>,
    Path(run_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let workflows = workflow_runtime(&state)?;
    let run = workflows.get_run(&run_id).await?;
    Ok(Json(json!({ "ok": true, "run": run })))
}

async fn cancel_workflow_run(
    State(state): State<AppState>,
    Path(run_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let workflows = workflow_runtime(&state)?;
    workflows.cancel_run(&run_id).await?;
    Ok(Json(json!({ "ok": true })))
}

async fn emit_workflow_event(
    State(state): State<AppState>,
    Json(request): Json<EmitWorkflowEventRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let workflows = workflow_runtime(&state)?;
    workflows
        .emit_event(&request.event_name, request.payload)
        .await?;
    Ok(Json(json!({ "ok": true })))
}

async fn invoke_workflow_webhook(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let workflows = workflow_runtime(&state)?;
    let registered = workflows
        .get_webhook(&slug)
        .ok_or_else(|| ApiError::NotFound("webhook not found".to_owned()))?;
    let spec = &registered.spec;
    let method_name = method.as_str().to_ascii_uppercase();
    if !spec
        .allowed_methods
        .iter()
        .any(|allowed| allowed == &method_name)
    {
        return Err(ApiError::MethodNotAllowed(
            "method not allowed for webhook".to_owned(),
        ));
    }
    let content_type = content_type(&headers);
    if !content_type.is_empty()
        && !spec
            .allowed_content_types
            .iter()
            .any(|allowed| allowed == &content_type)
    {
        return Err(ApiError::BadRequest(
            "unsupported webhook content type".to_owned(),
        ));
    }
    if raw_body.len() > MAX_WEBHOOK_BODY_BYTES {
        return Err(ApiError::PayloadTooLarge(
            "webhook payload too large".to_owned(),
        ));
    }
    verify_webhook_auth(spec, &headers, &raw_body)?;

    let raw_body_sha256 = hex::encode(Sha256::digest(&raw_body));
    let body = parse_webhook_body(&headers, &raw_body)?;
    let trigger_key = webhook_trigger_key(&slug, &raw_body_sha256, spec, &headers);
    let request = CreateWorkflowRunRequest {
        workflow_name: registered.workflow_name.clone(),
        input: json!({
            "webhook": {
                "slug": spec.slug,
                "provider": spec.provider,
                "method": method_name,
                "path": uri.path(),
                "headers": safe_webhook_headers(&headers, spec),
                "query": parse_query(uri.query().unwrap_or("")),
                "body": body,
                "raw_body_sha256": raw_body_sha256,
            }
        }),
        idempotency_key: Some(trigger_key),
        harness_type: None,
        max_attempts: None,
    };
    let run = workflows.create_run(request).await?;
    let status = if run.created {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(json!({
            "ok": true,
            "run_id": run.run_id,
            "task_id": run.task_id,
            "workflow_name": registered.workflow_name,
            "status": run.status,
            "idempotent": !run.created,
        })),
    ))
}

fn workflow_runtime(state: &AppState) -> Result<WorkflowRuntime, ApiError> {
    state.workflows()
}

fn db_pool(state: &AppState) -> Result<PgPool, ApiError> {
    state.pool()
}

async fn load_slack_archive_import(
    pool: &PgPool,
    import_id: &str,
) -> Result<SlackArchiveImportRow, ApiError> {
    let sql = format!(
        "SELECT {SLACK_ARCHIVE_IMPORT_COLUMNS} FROM slack_archive_imports WHERE import_id = $1"
    );
    sqlx::query_as::<_, SlackArchiveImportRow>(&sql)
        .bind(import_id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| ApiError::NotFound("archive import not found".to_owned()))
}

fn slack_archive_upload_config() -> Result<SlackArchiveUploadConfig, ApiError> {
    let bucket = env::var("SLACK_ARCHIVE_UPLOAD_BUCKET")
        .unwrap_or_default()
        .trim()
        .to_owned();
    if bucket.is_empty() {
        return Err(ApiError::BadRequest(
            "SLACK_ARCHIVE_UPLOAD_BUCKET is not configured".to_owned(),
        ));
    }
    let prefix = env::var("SLACK_ARCHIVE_UPLOAD_PREFIX")
        .unwrap_or_else(|_| "slack-archives".to_owned())
        .trim_matches('/')
        .to_owned();
    Ok(SlackArchiveUploadConfig {
        bucket,
        prefix,
        region: non_empty_env("SLACK_ARCHIVE_UPLOAD_REGION"),
        endpoint: non_empty_env("SLACK_ARCHIVE_UPLOAD_ENDPOINT"),
        presign_ttl: Duration::from_secs(positive_env_u64(
            "SLACK_ARCHIVE_UPLOAD_PRESIGN_TTL_SECONDS",
            900,
        )),
    })
}

fn non_empty_env(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn positive_env_u64(name: &str, default: u64) -> u64 {
    env::var(name)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(default)
}

fn prefixed_id(prefix: &str) -> String {
    format!("{prefix}_{}", Uuid::new_v4().simple())
}

fn clean_identifier(value: &str, field: &str) -> Result<String, ApiError> {
    let cleaned = sanitize_path_segment(value);
    if cleaned.is_empty() {
        return Err(ApiError::BadRequest(format!("{field} must not be empty")));
    }
    Ok(cleaned)
}

fn sanitize_path_segment(value: &str) -> String {
    value
        .trim()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
                ch
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim_matches('.')
        .trim_matches('_')
        .to_owned()
}

fn sanitize_filename(value: &str) -> Result<String, ApiError> {
    let basename = FsPath::new(value.trim())
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let filename = sanitize_path_segment(basename);
    if filename.is_empty() {
        return Err(ApiError::BadRequest(
            "filename must not be empty".to_owned(),
        ));
    }
    if !filename.to_ascii_lowercase().ends_with(".zip") {
        return Err(ApiError::BadRequest("filename must end in .zip".to_owned()));
    }
    Ok(filename)
}

fn slack_archive_object_key(
    prefix: &str,
    workspace_id: &str,
    import_id: &str,
    filename: &str,
) -> String {
    [prefix, workspace_id, import_id, filename]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

async fn s3_client(config: &SlackArchiveUploadConfig) -> S3Client {
    let mut loader = aws_config::defaults(BehaviorVersion::latest());
    if let Some(region) = &config.region {
        loader = loader.region(Region::new(region.clone()));
    }
    if let Some(endpoint) = &config.endpoint {
        loader = loader.endpoint_url(endpoint);
    }
    let shared_config = loader.load().await;
    let mut builder = S3ConfigBuilder::from(&shared_config);
    if config.endpoint.is_some() {
        builder = builder.force_path_style(true);
    }
    S3Client::from_conf(builder.build())
}

async fn presign_s3_put_url(
    config: &SlackArchiveUploadConfig,
    object_key: &str,
    content_type: &str,
) -> Result<String, ApiError> {
    let client = s3_client(config).await;
    let presigning = PresigningConfig::expires_in(config.presign_ttl)
        .map_err(|error| ApiError::Internal(error.to_string()))?;
    let request = client
        .put_object()
        .bucket(&config.bucket)
        .key(object_key)
        .content_type(content_type)
        .presigned(presigning)
        .await
        .map_err(|error| ApiError::Internal(error.to_string()))?;
    Ok(request.uri().to_string())
}

struct S3ObjectHead {
    size_bytes: Option<i64>,
    sha256: Option<String>,
}

async fn head_s3_object(
    config: &SlackArchiveUploadConfig,
    object_key: &str,
) -> Result<S3ObjectHead, ApiError> {
    let client = s3_client(config).await;
    let response = client
        .head_object()
        .bucket(&config.bucket)
        .key(object_key)
        .send()
        .await
        .map_err(|error| {
            ApiError::BadRequest(format!("archive object is not readable: {error}"))
        })?;
    let sha256 = response
        .metadata()
        .and_then(|metadata| metadata.get("sha256").cloned());
    Ok(S3ObjectHead {
        size_bytes: response.content_length(),
        sha256,
    })
}

fn content_type(headers: &HeaderMap) -> String {
    headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .split_once(';')
        .map(|(head, _)| head)
        .unwrap_or_else(|| {
            headers
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
        })
        .trim()
        .to_ascii_lowercase()
}

fn parse_webhook_body(headers: &HeaderMap, raw_body: &[u8]) -> Result<Value, ApiError> {
    if raw_body.is_empty() {
        return Ok(json!({}));
    }
    match content_type(headers).as_str() {
        "application/json" => serde_json::from_slice(raw_body)
            .map_err(|_| ApiError::BadRequest("invalid JSON webhook body".to_owned())),
        "application/x-www-form-urlencoded" => {
            let form = parse_form(std::str::from_utf8(raw_body).unwrap_or_default());
            if let Some(Value::String(payload)) = form.get("payload")
                && let Ok(value) = serde_json::from_str(payload)
            {
                return Ok(value);
            }
            Ok(Value::Object(form.into_iter().collect()))
        }
        _ => Ok(Value::String(
            String::from_utf8_lossy(raw_body).into_owned(),
        )),
    }
}

fn parse_query(query: &str) -> Value {
    Value::Object(parse_form(query).into_iter().collect())
}

fn parse_form(input: &str) -> BTreeMap<String, Value> {
    let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pair in input.split('&').filter(|part| !part.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode_form_component(key);
        let value = decode_form_component(value);
        values.entry(key).or_default().push(value);
    }
    values
        .into_iter()
        .map(|(key, mut values)| {
            let value = if values.len() == 1 {
                Value::String(values.pop().unwrap_or_default())
            } else {
                Value::Array(values.into_iter().map(Value::String).collect())
            };
            (key, value)
        })
        .collect()
}

fn decode_form_component(value: &str) -> String {
    let replaced = value.replace('+', " ");
    urlencoding::decode(&replaced)
        .map(|decoded| decoded.into_owned())
        .unwrap_or(replaced)
}

fn safe_webhook_headers(headers: &HeaderMap, spec: &WorkflowWebhookSpec) -> Value {
    let mut safe = serde_json::Map::new();
    let signature_header = signature_header_name(&spec.auth).map(|name| name.to_ascii_lowercase());
    for (name, value) in headers {
        let normalized = name.as_str().to_ascii_lowercase();
        if REDACTED_WEBHOOK_HEADERS.contains(&normalized.as_str())
            || signature_header.as_deref() == Some(normalized.as_str())
        {
            continue;
        }
        if let Ok(value) = value.to_str() {
            safe.insert(normalized, Value::String(value.to_owned()));
        }
    }
    Value::Object(safe)
}

fn webhook_trigger_key(
    slug: &str,
    raw_body_sha256: &str,
    spec: &WorkflowWebhookSpec,
    headers: &HeaderMap,
) -> String {
    match &spec.trigger_key {
        Some(WorkflowWebhookTriggerKey::Header { header }) => {
            if let Some(value) =
                header_value(headers, header).filter(|value| !value.trim().is_empty())
            {
                return format!(
                    "webhook:{slug}:{}:{}",
                    header.to_ascii_lowercase(),
                    value.trim()
                );
            }
        }
        Some(WorkflowWebhookTriggerKey::Static { value }) if !value.trim().is_empty() => {
            return format!("webhook:{slug}:{}", value.trim());
        }
        _ => {}
    }
    format!("webhook:{slug}:{raw_body_sha256}")
}

fn verify_webhook_auth(
    spec: &WorkflowWebhookSpec,
    headers: &HeaderMap,
    raw_body: &[u8],
) -> Result<(), ApiError> {
    match &spec.auth {
        WorkflowWebhookAuth::None => Ok(()),
        WorkflowWebhookAuth::Bearer { secret_ref } => {
            let expected = env::var(secret_ref).map_err(|_| {
                ApiError::Internal(format!(
                    "webhook auth secret {secret_ref} is not configured"
                ))
            })?;
            let Some(actual) = header_value(headers, "Authorization") else {
                return Err(ApiError::Unauthorized("missing bearer token".to_owned()));
            };
            let actual = actual
                .strip_prefix("Bearer ")
                .or_else(|| actual.strip_prefix("bearer "))
                .unwrap_or(actual.as_str())
                .trim();
            if constant_time_eq(actual.as_bytes(), expected.trim().as_bytes()) {
                Ok(())
            } else {
                Err(ApiError::Unauthorized("invalid bearer token".to_owned()))
            }
        }
        WorkflowWebhookAuth::Github { secret_ref } => verify_hmac_signature(
            "X-Hub-Signature-256",
            "sha256=",
            "hex",
            secret_ref,
            headers,
            raw_body,
        ),
        WorkflowWebhookAuth::Hmac {
            secret_ref,
            signature_header,
            signature_prefix,
            encoding,
            ..
        } => verify_hmac_signature(
            signature_header,
            signature_prefix,
            encoding,
            secret_ref,
            headers,
            raw_body,
        ),
    }
}

fn verify_hmac_signature(
    signature_header: &str,
    signature_prefix: &str,
    encoding: &str,
    secret_ref: &str,
    headers: &HeaderMap,
    raw_body: &[u8],
) -> Result<(), ApiError> {
    let Some(signature) = header_value(headers, signature_header) else {
        return Err(ApiError::Unauthorized(
            "missing webhook signature".to_owned(),
        ));
    };
    let secret = env::var(secret_ref).map_err(|_| {
        ApiError::Internal(format!(
            "webhook auth secret {secret_ref} is not configured"
        ))
    })?;
    let invalid = || ApiError::Unauthorized("invalid webhook signature".to_owned());
    let presented = signature
        .trim()
        .strip_prefix(signature_prefix)
        .ok_or_else(invalid)?;
    let presented = match encoding {
        "base64" => general_purpose::STANDARD
            .decode(presented)
            .map_err(|_| invalid())?,
        _ => hex::decode(presented).map_err(|_| invalid())?,
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|_| {
        ApiError::Internal(format!(
            "webhook auth secret {secret_ref} is not valid HMAC key material"
        ))
    })?;
    mac.update(raw_body);
    // `verify_slice` is a constant-time comparison.
    mac.verify_slice(&presented).map_err(|_| invalid())
}

/// Compare two byte strings in constant time (modulo length, which is not
/// secret here).
fn constant_time_eq(actual: &[u8], expected: &[u8]) -> bool {
    use subtle::ConstantTimeEq;

    actual.ct_eq(expected).into()
}

fn signature_header_name(auth: &WorkflowWebhookAuth) -> Option<&str> {
    match auth {
        WorkflowWebhookAuth::None | WorkflowWebhookAuth::Bearer { .. } => None,
        WorkflowWebhookAuth::Github { .. } => Some("X-Hub-Signature-256"),
        WorkflowWebhookAuth::Hmac {
            signature_header, ..
        } => Some(signature_header),
    }
}

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
}

#[cfg(test)]
mod webhook_tests {
    use super::*;

    #[test]
    fn parses_form_payload_json() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        let body =
            parse_webhook_body(&headers, br#"payload=%7B%22hello%22%3A%22form%22%7D"#).unwrap();
        assert_eq!(body, json!({"hello": "form"}));
    }

    #[test]
    fn redacts_sensitive_and_signature_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer secret".parse().unwrap());
        headers.insert("cookie", "session=secret".parse().unwrap());
        headers.insert("x-test-signature", "sha256=secret".parse().unwrap());
        headers.insert("x-test-delivery", "delivery-1".parse().unwrap());
        let spec = WorkflowWebhookSpec {
            slug: "unit".to_owned(),
            provider: None,
            auth: WorkflowWebhookAuth::Hmac {
                secret_ref: "TEST_WEBHOOK_SECRET".to_owned(),
                signature_header: "X-Test-Signature".to_owned(),
                algorithm: "sha256".to_owned(),
                signature_prefix: "sha256=".to_owned(),
                encoding: "hex".to_owned(),
            },
            trigger_key: None,
            allowed_methods: vec!["POST".to_owned()],
            allowed_content_types: vec!["application/json".to_owned()],
        };
        let safe = safe_webhook_headers(&headers, &spec);
        assert_eq!(safe, json!({"x-test-delivery": "delivery-1"}));
    }

    #[test]
    fn derives_header_trigger_key() {
        let mut headers = HeaderMap::new();
        headers.insert("x-test-delivery", "delivery-1".parse().unwrap());
        let spec = WorkflowWebhookSpec {
            slug: "unit".to_owned(),
            provider: None,
            auth: WorkflowWebhookAuth::None,
            trigger_key: Some(WorkflowWebhookTriggerKey::Header {
                header: "X-Test-Delivery".to_owned(),
            }),
            allowed_methods: vec!["POST".to_owned()],
            allowed_content_types: vec!["application/json".to_owned()],
        };
        assert_eq!(
            webhook_trigger_key("unit", "abc", &spec, &headers),
            "webhook:unit:x-test-delivery:delivery-1"
        );
    }

    #[test]
    fn verifies_hmac_signature() {
        let raw_body = br#"{"hello":"signed"}"#;
        let secret_ref = "CENTRAUR_TEST_WEBHOOK_SECRET";
        unsafe {
            env::set_var(secret_ref, "test-webhook-secret");
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(b"test-webhook-secret").unwrap();
        mac.update(raw_body);
        let signature = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        let mut headers = HeaderMap::new();
        headers.insert("x-test-signature", signature.parse().unwrap());
        verify_hmac_signature(
            "X-Test-Signature",
            "sha256=",
            "hex",
            secret_ref,
            &headers,
            raw_body,
        )
        .unwrap();
    }

    #[test]
    fn verifies_uppercase_hex_hmac_signature() {
        let raw_body = br#"{"hello":"signed"}"#;
        let secret_ref = "CENTRAUR_TEST_WEBHOOK_SECRET_UPPER";
        unsafe {
            env::set_var(secret_ref, "test-webhook-secret");
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(b"test-webhook-secret").unwrap();
        mac.update(raw_body);
        let signature = format!(
            "sha256={}",
            hex::encode(mac.finalize().into_bytes()).to_uppercase()
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-test-signature", signature.parse().unwrap());
        verify_hmac_signature(
            "X-Test-Signature",
            "sha256=",
            "hex",
            secret_ref,
            &headers,
            raw_body,
        )
        .unwrap();
    }

    #[test]
    fn verifies_base64_hmac_signature() {
        let raw_body = br#"{"hello":"signed"}"#;
        let secret_ref = "CENTRAUR_TEST_WEBHOOK_SECRET_B64";
        unsafe {
            env::set_var(secret_ref, "test-webhook-secret");
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(b"test-webhook-secret").unwrap();
        mac.update(raw_body);
        let signature = general_purpose::STANDARD.encode(mac.finalize().into_bytes());
        let mut headers = HeaderMap::new();
        headers.insert("x-test-signature", signature.parse().unwrap());
        verify_hmac_signature(
            "X-Test-Signature",
            "",
            "base64",
            secret_ref,
            &headers,
            raw_body,
        )
        .unwrap();
    }

    #[test]
    fn rejects_invalid_hmac_signature() {
        let secret_ref = "CENTRAUR_TEST_WEBHOOK_SECRET_REJECT";
        unsafe {
            env::set_var(secret_ref, "test-webhook-secret");
        }
        let mut headers = HeaderMap::new();
        for bad_signature in [
            // Valid hex, wrong digest.
            format!("sha256={}", hex::encode([0_u8; 32])),
            // Missing prefix.
            hex::encode([0_u8; 32]),
            // Not decodable.
            "sha256=not-hex".to_owned(),
        ] {
            headers.insert("x-test-signature", bad_signature.parse().unwrap());
            let error = verify_hmac_signature(
                "X-Test-Signature",
                "sha256=",
                "hex",
                secret_ref,
                &headers,
                br#"{"hello":"signed"}"#,
            )
            .unwrap_err();
            assert!(matches!(error, ApiError::Unauthorized(_)));
        }
    }

    #[test]
    fn missing_webhook_secret_is_internal_error() {
        let mut headers = HeaderMap::new();
        headers.insert("x-test-signature", "sha256=00".parse().unwrap());
        let error = verify_hmac_signature(
            "X-Test-Signature",
            "sha256=",
            "hex",
            "CENTRAUR_TEST_WEBHOOK_SECRET_UNSET",
            &headers,
            b"{}",
        )
        .unwrap_err();
        assert!(matches!(error, ApiError::Internal(_)));
    }
}
