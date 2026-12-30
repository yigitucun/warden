-- Warden v1.4.0 Slice 1: Account Linking (Federated Identity Linking & Unlinking)

ALTER TABLE user_federated_identities
    ADD COLUMN IF NOT EXISTS external_username TEXT,
    ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ;

UPDATE user_federated_identities
SET last_used_at = created_at
WHERE last_used_at IS NULL;

-- Enforce at most one linked external identity per (realm, user, provider).
-- Note: uq_user_federated_identities_external (realm_id, provider_id, external_user_id) already exists from V16.
ALTER TABLE user_federated_identities
    ADD CONSTRAINT uq_user_federated_identities_user_provider
        UNIQUE (realm_id, user_id, provider_id);

-- Realm-level account linking policy.
-- Defaults preserve existing Warden behavior (manual-only linking prevents silent email-collision takeover).
ALTER TABLE realms
    ADD COLUMN account_linking_mode VARCHAR(32) NOT NULL DEFAULT 'MANUAL_ONLY',
    ADD COLUMN allow_self_service_account_linking BOOLEAN NOT NULL DEFAULT TRUE;

ALTER TABLE realms
    ADD CONSTRAINT chk_realms_account_linking_mode
        CHECK (account_linking_mode IN ('MANUAL_ONLY', 'VERIFIED_EMAIL_AUTO'));
