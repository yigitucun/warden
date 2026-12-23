-- Warden v0.6.0 performance indexes, trigram search indexes, tie-breaker completions,
-- and verified redundant index cleanup.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- 1. oauth2_authorizations: exact expression index matching DataRetentionService.purgeOAuth2Authorizations
CREATE INDEX idx_oauth2_authorizations_max_expiry
    ON oauth2_authorizations (
        GREATEST(
            COALESCE(authorization_code_expires_at, '-infinity'::timestamptz),
            COALESCE(access_token_expires_at, '-infinity'::timestamptz),
            COALESCE(oidc_id_token_expires_at, '-infinity'::timestamptz),
            COALESCE(refresh_token_expires_at, '-infinity'::timestamptz),
            COALESCE(user_code_expires_at, '-infinity'::timestamptz),
            COALESCE(device_code_expires_at, '-infinity'::timestamptz)
        )
    );

-- 2. user_action_tokens: retention used_at lookup and partial unused-token invalidation
CREATE INDEX idx_user_action_tokens_used_at
    ON user_action_tokens (used_at)
    WHERE used_at IS NOT NULL;

CREATE INDEX idx_user_action_tokens_realm_user_type_unused
    ON user_action_tokens (realm_id, user_id, token_type)
    WHERE used_at IS NULL;

DROP INDEX IF EXISTS idx_user_action_tokens_realm_user_type;

-- 3. webhook_deliveries: due queue ordering and realm-scoped tie-breaker pagination
DROP INDEX IF EXISTS idx_webhook_deliveries_due;

CREATE INDEX idx_webhook_deliveries_due_queue
    ON webhook_deliveries (next_attempt_at ASC, created_at ASC)
    WHERE status IN ('PENDING', 'FAILED');

CREATE INDEX idx_webhook_deliveries_realm_created_id
    ON webhook_deliveries (realm_id, created_at DESC, id DESC);

CREATE INDEX idx_webhook_deliveries_realm_webhook_created
    ON webhook_deliveries (realm_id, webhook_id, created_at DESC, id DESC);

DROP INDEX IF EXISTS idx_webhook_deliveries_realm_created;
DROP INDEX IF EXISTS idx_webhook_deliveries_webhook_created;

-- 4. oauth2_authorization_consents: realm + principal lookup for user consent listing
CREATE INDEX idx_oauth2_authorization_consents_realm_principal
    ON oauth2_authorization_consents (realm_id, principal_name);

-- 5. audit_logs: tie-breaker pagination and partial actor/target indexes
CREATE INDEX idx_audit_logs_realm_created_id
    ON audit_logs (realm_id, created_at DESC, id DESC);

CREATE INDEX idx_audit_logs_realm_actor_user_created_id
    ON audit_logs (realm_id, actor_user_id, created_at DESC, id DESC)
    WHERE actor_user_id IS NOT NULL;

CREATE INDEX idx_audit_logs_realm_actor_username_created_id
    ON audit_logs (realm_id, actor_username, created_at DESC, id DESC)
    WHERE actor_username IS NOT NULL;

CREATE INDEX idx_audit_logs_realm_target_created_id
    ON audit_logs (realm_id, target_id, created_at DESC, id DESC)
    WHERE target_id IS NOT NULL;

DROP INDEX IF EXISTS idx_audit_logs_realm_created_at;
DROP INDEX IF EXISTS idx_audit_logs_action;

-- 6. Trigram GIN search indexes matching LOWER(...) LIKE '%...%' queries
CREATE INDEX idx_users_username_trgm
    ON users USING GIN (LOWER(username) gin_trgm_ops);

CREATE INDEX idx_users_email_trgm
    ON users USING GIN (LOWER(COALESCE(email, '')) gin_trgm_ops);

CREATE INDEX idx_groups_name_trgm
    ON groups USING GIN (LOWER(name) gin_trgm_ops);

CREATE INDEX idx_groups_description_trgm
    ON groups USING GIN (LOWER(COALESCE(description, '')) gin_trgm_ops);

CREATE INDEX idx_user_sessions_ip_address_active_trgm
    ON user_sessions USING GIN (LOWER(COALESCE(ip_address, '')) gin_trgm_ops)
    WHERE revoked_at IS NULL;

-- 7. Tie-breaker / ordering completions
CREATE INDEX idx_user_passkeys_realm_user_created_id
    ON user_passkeys (realm_id, user_id, created_at DESC, id DESC);

DROP INDEX IF EXISTS idx_user_passkeys_realm_user_created;

CREATE INDEX idx_user_federated_identities_realm_user_created
    ON user_federated_identities (realm_id, user_id, created_at ASC);

DROP INDEX IF EXISTS idx_user_federated_identities_realm_user;

-- 8. Redundant index cleanup (definite duplicates)
DROP INDEX IF EXISTS idx_user_sessions_session_id;
DROP INDEX IF EXISTS idx_user_sessions_realm_active;
DROP INDEX IF EXISTS idx_groups_realm_id;
DROP INDEX IF EXISTS idx_user_groups_user_id;
DROP INDEX IF EXISTS idx_group_roles_group_id;

-- 9. Redundant index cleanup (verified covered by composite/unique indexes and never queried without leading column)
-- Note: idx_user_groups_group_id is intentionally KEPT because GroupQueryRepository joins user_groups on group_id without ug.realm_id.
DROP INDEX IF EXISTS idx_users_realm_id;
DROP INDEX IF EXISTS idx_users_username;
DROP INDEX IF EXISTS idx_users_email;
DROP INDEX IF EXISTS idx_credentials_realm_id;
DROP INDEX IF EXISTS idx_credentials_user_id;
DROP INDEX IF EXISTS idx_oauth2_clients_realm_id;
DROP INDEX IF EXISTS idx_oauth2_clients_client_id;
DROP INDEX IF EXISTS idx_oauth2_authorizations_realm_id;
DROP INDEX IF EXISTS idx_jwk_keys_realm_id;
DROP INDEX IF EXISTS idx_roles_realm_id;
DROP INDEX IF EXISTS idx_realm_identity_providers_realm_id;
DROP INDEX IF EXISTS idx_realm_webhooks_realm_id;
DROP INDEX IF EXISTS idx_group_roles_role_id;
