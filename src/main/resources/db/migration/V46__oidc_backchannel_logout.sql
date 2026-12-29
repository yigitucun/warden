-- OIDC Back-Channel Logout 1.0 schema:
-- 1) Client backchannel_logout_uri & backchannel_logout_session_required
-- 2) Opaque non-secret oidc_sid on user_sessions (never exposing raw Spring Session cookie IDs)
-- 3) Session/issuer/subject binding on oauth2_authorizations
-- 4) Transactional outbox table oidc_backchannel_logout_deliveries

ALTER TABLE oauth2_clients
    ADD COLUMN backchannel_logout_uri VARCHAR(1000),
    ADD COLUMN backchannel_logout_session_required BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE user_sessions
    ADD COLUMN oidc_sid VARCHAR(64) DEFAULT replace(gen_random_uuid()::text, '-', '');

UPDATE user_sessions
SET oidc_sid = replace(gen_random_uuid()::text, '-', '')
WHERE oidc_sid IS NULL;

ALTER TABLE user_sessions
    ALTER COLUMN oidc_sid SET NOT NULL,
    ADD CONSTRAINT uq_user_sessions_oidc_sid UNIQUE (oidc_sid);

CREATE INDEX idx_user_sessions_realm_oidc_sid
    ON user_sessions (realm_id, oidc_sid);

ALTER TABLE oauth2_authorizations
    ADD COLUMN oidc_sid VARCHAR(64),
    ADD COLUMN oidc_issuer VARCHAR(512),
    ADD COLUMN oidc_subject VARCHAR(255);

CREATE INDEX idx_oauth2_authorizations_realm_oidc_sid
    ON oauth2_authorizations (realm_id, oidc_sid)
    WHERE oidc_sid IS NOT NULL;

CREATE INDEX idx_oauth2_authorizations_realm_principal
    ON oauth2_authorizations (realm_id, principal_name);

CREATE TABLE oidc_backchannel_logout_deliveries (
    id UUID PRIMARY KEY,
    realm_id UUID NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    registered_client_id UUID NOT NULL,
    client_id TEXT NOT NULL,
    user_id UUID,
    oidc_sid VARCHAR(64),
    issuer VARCHAR(512) NOT NULL,
    target_uri VARCHAR(1000) NOT NULL,
    logout_token_jti VARCHAR(64) NOT NULL,
    subject VARCHAR(255) NOT NULL,
    status VARCHAR(16) NOT NULL,
    attempt_count INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 5,
    next_attempt_at TIMESTAMPTZ NOT NULL,
    last_http_status INT,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    delivered_at TIMESTAMPTZ,
    CONSTRAINT fk_oidc_bcl_deliveries_client
        FOREIGN KEY (realm_id, registered_client_id)
        REFERENCES oauth2_clients (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_oidc_bcl_deliveries_user
        FOREIGN KEY (realm_id, user_id)
        REFERENCES users (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_oidc_bcl_deliveries_status
        CHECK (status IN ('PENDING', 'DELIVERED', 'FAILED')),
    CONSTRAINT chk_oidc_bcl_deliveries_max_attempts
        CHECK (max_attempts > 0)
);

CREATE INDEX idx_oidc_bcl_deliveries_due
    ON oidc_backchannel_logout_deliveries (next_attempt_at, created_at)
    WHERE status = 'PENDING';

CREATE INDEX idx_oidc_bcl_deliveries_realm_created
    ON oidc_backchannel_logout_deliveries (realm_id, created_at DESC);

CREATE INDEX idx_oidc_bcl_deliveries_client_created
    ON oidc_backchannel_logout_deliveries (realm_id, registered_client_id, created_at DESC);

CREATE INDEX idx_oidc_bcl_deliveries_retention
    ON oidc_backchannel_logout_deliveries (status, created_at);
