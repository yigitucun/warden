CREATE TABLE oauth2_refresh_token_history (
    token_hash VARCHAR(64) PRIMARY KEY,
    realm_id UUID NOT NULL,
    authorization_id TEXT NOT NULL,
    registered_client_id UUID NOT NULL,
    principal_name TEXT NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_ort_history_realm FOREIGN KEY (realm_id) REFERENCES realms (id),
    CONSTRAINT fk_ort_history_client FOREIGN KEY (realm_id, registered_client_id)
        REFERENCES oauth2_clients (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_ort_history_status CHECK (status IN ('ACTIVE', 'CONSUMED', 'REVOKED'))
);

CREATE INDEX idx_ort_history_realm_auth
    ON oauth2_refresh_token_history (realm_id, authorization_id);

CREATE INDEX idx_ort_history_expires_at
    ON oauth2_refresh_token_history (expires_at);

INSERT INTO oauth2_refresh_token_history (
    token_hash,
    realm_id,
    authorization_id,
    registered_client_id,
    principal_name,
    status,
    expires_at,
    created_at
)
SELECT
    refresh_token_hash,
    realm_id,
    id,
    registered_client_id,
    principal_name,
    'ACTIVE',
    COALESCE(refresh_token_expires_at, now() + interval '7 days'),
    COALESCE(refresh_token_issued_at, now())
FROM oauth2_authorizations
WHERE refresh_token_hash IS NOT NULL
ON CONFLICT (token_hash) DO NOTHING;
