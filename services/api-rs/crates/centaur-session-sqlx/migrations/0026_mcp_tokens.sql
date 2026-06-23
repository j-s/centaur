create table if not exists centaur_mcp_tokens (
    token_id text primary key,
    token_hash text not null unique,
    principal_id text not null,
    name text not null,
    scopes text[] not null default '{}',
    expires_at timestamptz,
    revoked_at timestamptz,
    last_used_at timestamptz,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

create index if not exists centaur_mcp_tokens_principal_idx
    on centaur_mcp_tokens (principal_id);

create index if not exists centaur_mcp_tokens_active_hash_idx
    on centaur_mcp_tokens (token_hash)
    where revoked_at is null;
