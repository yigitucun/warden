-- Warden v1.2.0 Slice 4: Trusted devices, conditional MFA policies, WebAuthn 2FA, and password history.

ALTER TABLE realms
    DROP CONSTRAINT chk_realms_mfa_policy;

ALTER TABLE realms
    ADD CONSTRAINT chk_realms_mfa_policy
        CHECK (mfa_policy IN ('NEVER', 'ALWAYS', 'ADMINS_ONLY'));

ALTER TABLE realms
    ADD COLUMN totp_mfa_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN recovery_codes_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN webauthn_mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN trusted_device_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN trusted_device_ttl_days INT NOT NULL DEFAULT 30,
    ADD COLUMN password_history_count INT NOT NULL DEFAULT 0;

ALTER TABLE realms
    ADD CONSTRAINT chk_realms_recovery_requires_totp
        CHECK (NOT recovery_codes_enabled OR totp_mfa_enabled),
    ADD CONSTRAINT chk_realms_trusted_device_ttl
        CHECK (trusted_device_ttl_days BETWEEN 1 AND 90),
    ADD CONSTRAINT chk_realms_password_history_count
        CHECK (password_history_count BETWEEN 0 AND 12);

CREATE TABLE user_trusted_devices (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    user_id UUID NOT NULL,
    token_hash CHAR(64) NOT NULL,
    device_label VARCHAR(160),
    user_agent VARCHAR(512),
    ip_address VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    CONSTRAINT fk_utd_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT fk_utd_user FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_utd_expiry CHECK (expires_at > created_at)
);

CREATE UNIQUE INDEX uq_utd_token_hash
    ON user_trusted_devices (token_hash);

CREATE INDEX idx_utd_realm_user
    ON user_trusted_devices (realm_id, user_id);

CREATE INDEX idx_utd_expires_at
    ON user_trusted_devices (expires_at);

CREATE TABLE user_password_history (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    user_id UUID NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_uph_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT fk_uph_user FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_uph_realm_user_created
    ON user_password_history (realm_id, user_id, created_at DESC);
