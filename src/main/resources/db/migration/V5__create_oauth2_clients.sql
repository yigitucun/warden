CREATE TABLE oauth2_clients (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    client_id TEXT NOT NULL,
    client_secret_hash TEXT,
    client_name TEXT NOT NULL,
    authentication_methods TEXT[] NOT NULL DEFAULT '{}',
    grant_types TEXT[] NOT NULL DEFAULT '{}',
    redirect_uris TEXT[] NOT NULL DEFAULT '{}',
    post_logout_redirect_uris TEXT[] NOT NULL DEFAULT '{}',
    scopes TEXT[] NOT NULL DEFAULT '{}',
    require_pkce BOOLEAN NOT NULL DEFAULT TRUE,
    require_consent BOOLEAN NOT NULL DEFAULT FALSE,
    access_token_ttl_seconds INT NOT NULL DEFAULT 900,
    refresh_token_ttl_seconds INT NOT NULL DEFAULT 2592000,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_oauth2_clients_realm FOREIGN KEY (realm_id) REFERENCES realms (id),
    CONSTRAINT uq_oauth2_clients_realm_client_id UNIQUE (realm_id, client_id),
    CONSTRAINT uq_oauth2_clients_realm_id UNIQUE (realm_id, id),
    CONSTRAINT chk_oauth2_clients_access_token_ttl CHECK (access_token_ttl_seconds > 0),
    CONSTRAINT chk_oauth2_clients_refresh_token_ttl CHECK (refresh_token_ttl_seconds > 0)
);

CREATE INDEX idx_oauth2_clients_realm_id ON oauth2_clients (realm_id);
CREATE INDEX idx_oauth2_clients_client_id ON oauth2_clients (client_id);
