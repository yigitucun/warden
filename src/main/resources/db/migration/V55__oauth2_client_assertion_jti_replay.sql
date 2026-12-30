-- Multi-node PostgreSQL replay protection for RFC 7523 private_key_jwt client assertion JTIs.

CREATE TABLE oauth2_client_assertion_jtis (
    realm_id UUID NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    client_id VARCHAR(255) NOT NULL,
    jti_hash VARCHAR(64) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (realm_id, client_id, jti_hash)
);

CREATE INDEX idx_oauth2_client_assertion_jtis_expires_at
    ON oauth2_client_assertion_jtis (expires_at);
