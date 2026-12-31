-- SCIM 2.0 Provisioning (RFC 7643 / RFC 7644) - Phase 1:
-- 1) Bearer tokens table (realm-wide or organization-scoped, SHA-256 hashed)
-- 2) External ID columns and realm-scoped partial unique indexes on users & groups
-- 3) Preserve pending OIDC Back-Channel Logout outbox deliveries when a user is hard-deleted

CREATE TABLE scim_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    organization_id UUID NULL,
    name VARCHAR(120) NOT NULL,
    token_prefix VARCHAR(24) NOT NULL,
    token_hash VARCHAR(64) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at TIMESTAMPTZ NULL,
    last_used_at TIMESTAMPTZ NULL,
    created_by VARCHAR(255) NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    CONSTRAINT uq_scim_tokens_token_hash UNIQUE (token_hash),
    CONSTRAINT fk_scim_tokens_organization
        FOREIGN KEY (realm_id, organization_id)
        REFERENCES organizations (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_scim_tokens_name
        CHECK (char_length(btrim(name)) BETWEEN 1 AND 120),
    CONSTRAINT chk_scim_tokens_prefix
        CHECK (char_length(btrim(token_prefix)) BETWEEN 1 AND 24),
    CONSTRAINT chk_scim_tokens_hash_hex
        CHECK (token_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX idx_scim_tokens_realm_id
    ON scim_tokens (realm_id);

CREATE INDEX idx_scim_tokens_realm_org
    ON scim_tokens (realm_id, organization_id);

ALTER TABLE users
    ADD COLUMN scim_external_id VARCHAR(255) NULL;

CREATE UNIQUE INDEX ux_users_realm_scim_external_id
    ON users (realm_id, scim_external_id)
    WHERE scim_external_id IS NOT NULL;

ALTER TABLE groups
    ADD COLUMN scim_external_id VARCHAR(255) NULL;

CREATE UNIQUE INDEX ux_groups_realm_scim_external_id
    ON groups (realm_id, scim_external_id)
    WHERE scim_external_id IS NOT NULL;

-- Preserve pending Back-Channel Logout deliveries when a user is hard-deleted (e.g. SCIM DELETE /Users/{id})
-- so asynchronous RP logout notifications still fire with the captured subject/sid.
ALTER TABLE oidc_backchannel_logout_deliveries
    DROP CONSTRAINT fk_oidc_bcl_deliveries_user,
    ADD CONSTRAINT fk_oidc_bcl_deliveries_user
        FOREIGN KEY (realm_id, user_id)
        REFERENCES users (realm_id, id) ON DELETE SET NULL (user_id);
