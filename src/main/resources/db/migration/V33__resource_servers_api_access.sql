CREATE TABLE oauth2_resource_servers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    identifier TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    access_token_ttl_seconds INT,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_oauth2_resource_servers_realm
        FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT uq_oauth2_resource_servers_realm_identifier
        UNIQUE (realm_id, identifier),
    CONSTRAINT uq_oauth2_resource_servers_realm_id
        UNIQUE (realm_id, id),
    CONSTRAINT chk_oauth2_resource_servers_name
        CHECK (char_length(btrim(name)) BETWEEN 1 AND 120),
    CONSTRAINT chk_oauth2_resource_servers_identifier
        CHECK (char_length(btrim(identifier)) BETWEEN 1 AND 255),
    CONSTRAINT chk_oauth2_resource_servers_description
        CHECK (description IS NULL OR char_length(description) <= 255),
    CONSTRAINT chk_oauth2_resource_servers_ttl
        CHECK (access_token_ttl_seconds IS NULL OR access_token_ttl_seconds > 0)
);

CREATE INDEX idx_oauth2_resource_servers_realm_id
    ON oauth2_resource_servers (realm_id);

CREATE INDEX idx_oauth2_resource_servers_realm_name
    ON oauth2_resource_servers (realm_id, name);

CREATE TABLE oauth2_resource_server_scopes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    resource_server_id UUID NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_oauth2_rs_scopes_realm
        FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT fk_oauth2_rs_scopes_server
        FOREIGN KEY (realm_id, resource_server_id) REFERENCES oauth2_resource_servers (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT uq_oauth2_rs_scopes_server_name
        UNIQUE (resource_server_id, name),
    CONSTRAINT chk_oauth2_rs_scopes_name
        CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
    CONSTRAINT chk_oauth2_rs_scopes_description
        CHECK (description IS NULL OR char_length(description) <= 255)
);

CREATE INDEX idx_oauth2_rs_scopes_realm_server
    ON oauth2_resource_server_scopes (realm_id, resource_server_id);

CREATE TABLE oauth2_client_api_access (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    registered_client_id UUID NOT NULL,
    resource_server_id UUID NOT NULL,
    access_channel TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    allowed_scopes TEXT[] NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_oauth2_client_api_access_realm
        FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT fk_oauth2_client_api_access_client
        FOREIGN KEY (realm_id, registered_client_id) REFERENCES oauth2_clients (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_oauth2_client_api_access_server
        FOREIGN KEY (realm_id, resource_server_id) REFERENCES oauth2_resource_servers (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_oauth2_client_api_access_channel
        CHECK (access_channel IN ('USER_DELEGATED', 'CLIENT_M2M')),
    CONSTRAINT uq_oauth2_client_api_access_unique
        UNIQUE (realm_id, registered_client_id, resource_server_id, access_channel)
);

CREATE INDEX idx_oauth2_client_api_access_realm_client
    ON oauth2_client_api_access (realm_id, registered_client_id);

CREATE INDEX idx_oauth2_client_api_access_realm_server
    ON oauth2_client_api_access (realm_id, resource_server_id);
