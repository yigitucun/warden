CREATE TABLE realm_forward_auth (
    realm_id UUID PRIMARY KEY,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    allowed_hosts TEXT[] NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_realm_forward_auth_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE
);
