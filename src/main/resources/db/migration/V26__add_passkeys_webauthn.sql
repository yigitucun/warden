ALTER TABLE realms
    ADD COLUMN passkeys_enabled BOOLEAN NOT NULL DEFAULT TRUE;

CREATE TABLE user_passkey_handles (
    realm_id UUID NOT NULL,
    user_id UUID NOT NULL,
    user_handle BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_user_passkey_handles PRIMARY KEY (realm_id, user_id),
    CONSTRAINT uq_user_passkey_handles_realm_handle UNIQUE (realm_id, user_handle),
    CONSTRAINT chk_user_passkey_handles_length CHECK (octet_length(user_handle) = 32),
    CONSTRAINT fk_user_passkey_handles_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT fk_user_passkey_handles_user FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE
);

CREATE TABLE user_passkeys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    user_id UUID NOT NULL,
    credential_id BYTEA NOT NULL,
    public_key_cose BYTEA NOT NULL,
    sign_count BIGINT NOT NULL DEFAULT 0,
    aaguid UUID,
    transports TEXT[] NOT NULL DEFAULT '{}',
    backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state BOOLEAN NOT NULL DEFAULT FALSE,
    uv_initialized BOOLEAN NOT NULL DEFAULT FALSE,
    label VARCHAR(128),
    created_at TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    CONSTRAINT uq_user_passkeys_realm_credential UNIQUE (realm_id, credential_id),
    CONSTRAINT fk_user_passkeys_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT fk_user_passkeys_user FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_user_passkeys_realm_user_created
    ON user_passkeys (realm_id, user_id, created_at DESC);
