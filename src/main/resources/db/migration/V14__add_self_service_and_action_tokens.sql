ALTER TABLE realms
    ADD COLUMN registration_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN email_verification_required BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN password_reset_enabled BOOLEAN NOT NULL DEFAULT TRUE;

CREATE TABLE user_action_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    user_id UUID NOT NULL,
    token_type TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_user_action_tokens_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT fk_user_action_tokens_user FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT uq_user_action_tokens_token_hash UNIQUE (token_hash),
    CONSTRAINT chk_user_action_tokens_type CHECK (token_type IN ('EMAIL_VERIFICATION', 'PASSWORD_RESET'))
);

CREATE INDEX idx_user_action_tokens_realm_user_type ON user_action_tokens (realm_id, user_id, token_type);
CREATE INDEX idx_user_action_tokens_expires_at ON user_action_tokens (expires_at);
