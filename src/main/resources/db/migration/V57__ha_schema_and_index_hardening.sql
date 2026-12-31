-- Warden v1.6.1 Hardening (Package 3):
-- 1) Widen SPRING_SESSION.PRINCIPAL_NAME to VARCHAR(255) for SCIM usernames (P0-4)
-- 2) Enforce single active JWK signing key per realm (P0-7)
-- 3) Cascade realm deletion for jwk_keys and oauth2_refresh_token_history (P1-13)
-- 4) Multi-node PostgreSQL ALTCHA replay protection table (P1-14)
-- 5) Atomic single-OPEN-alert partial unique index on security_alerts (P2-6)
-- 6) Hot-query, SCIM functional, retention, and missing child FK indexes (P1-12, P1-13)
-- 7) Drop verified redundant prefix indexes (P2-10)

-- 1. SCIM Login Compatibility (P0-4)
ALTER TABLE SPRING_SESSION
    ALTER COLUMN PRINCIPAL_NAME TYPE VARCHAR(255);

-- 2. Single Active JWK Key per Realm (P0-7)
WITH ranked_active AS (
    SELECT id,
           ROW_NUMBER() OVER (PARTITION BY realm_id ORDER BY created_at DESC, id DESC) AS rn
    FROM jwk_keys
    WHERE active = TRUE
)
UPDATE jwk_keys k
SET active = FALSE,
    rotated_at = COALESCE(k.rotated_at, NOW())
FROM ranked_active r
WHERE k.id = r.id
  AND r.rn > 1;

CREATE UNIQUE INDEX uq_jwk_keys_realm_single_active
    ON jwk_keys (realm_id)
    WHERE active = TRUE;

-- 3. Allow Deleting Empty Realms That Issued Tokens/JWKS (P1-13)
ALTER TABLE jwk_keys
    DROP CONSTRAINT fk_jwk_keys_realm,
    ADD CONSTRAINT fk_jwk_keys_realm
        FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE;

ALTER TABLE oauth2_refresh_token_history
    DROP CONSTRAINT fk_ort_history_realm,
    ADD CONSTRAINT fk_ort_history_realm
        FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE;

-- 4. Multi-Node ALTCHA Replay Protection Table (P1-14)
CREATE TABLE altcha_consumed_challenges (
    realm_id UUID NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    challenge_hash VARCHAR(64) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (realm_id, challenge_hash)
);

CREATE INDEX idx_altcha_consumed_challenges_expires_at
    ON altcha_consumed_challenges (expires_at);

-- 5. Atomic Single Open Security Alert (P2-6)
WITH ranked_open_alerts AS (
    SELECT id,
           ROW_NUMBER() OVER (
               PARTITION BY realm_id, alert_type, COALESCE(source_ip, ''), COALESCE(subject_username, '')
               ORDER BY last_seen_at DESC, id DESC
           ) AS rn
    FROM security_alerts
    WHERE status = 'OPEN'
)
UPDATE security_alerts sa
SET status = 'RESOLVED',
    resolved_by = COALESCE(sa.resolved_by, 'system:dedup'),
    resolved_at = COALESCE(sa.resolved_at, NOW())
FROM ranked_open_alerts r
WHERE sa.id = r.id
  AND r.rn > 1;

CREATE UNIQUE INDEX uq_security_alerts_open_dedup
    ON security_alerts (
        realm_id,
        alert_type,
        COALESCE(source_ip, ''),
        COALESCE(subject_username, '')
    )
    WHERE status = 'OPEN';

-- 6. Hot Query, SCIM Functional, Retention & Missing Child FK Indexes (P1-12, P1-13)
CREATE INDEX idx_ort_history_realm_principal_unrevoked
    ON oauth2_refresh_token_history (realm_id, principal_name)
    WHERE status <> 'REVOKED';

CREATE INDEX idx_users_realm_lower_scim_external_id
    ON users (realm_id, LOWER(scim_external_id))
    WHERE scim_external_id IS NOT NULL;

CREATE INDEX idx_groups_realm_lower_scim_external_id
    ON groups (realm_id, LOWER(scim_external_id))
    WHERE scim_external_id IS NOT NULL;

CREATE INDEX idx_groups_realm_lower_name
    ON groups (realm_id, LOWER(name));

CREATE INDEX idx_email_mfa_challenges_expires_at
    ON email_mfa_challenges (expires_at);

CREATE INDEX idx_oidc_bcl_deliveries_realm_user
    ON oidc_backchannel_logout_deliveries (realm_id, user_id)
    WHERE user_id IS NOT NULL;

CREATE INDEX idx_ort_history_realm_client
    ON oauth2_refresh_token_history (realm_id, registered_client_id);

CREATE INDEX idx_user_invitations_realm_inviter
    ON user_invitations (realm_id, inviter_user_id)
    WHERE inviter_user_id IS NOT NULL;

CREATE INDEX idx_user_invitations_realm_client
    ON user_invitations (realm_id, client_id)
    WHERE client_id IS NOT NULL;

CREATE INDEX idx_user_invitation_roles_realm_role
    ON user_invitation_roles (realm_id, role_id);

CREATE INDEX idx_user_invitation_org_roles_realm_org_role
    ON user_invitation_org_roles (realm_id, organization_id, role_id);

CREATE INDEX idx_waitlist_realm_reviewed_by
    ON realm_waitlist_entries (realm_id, reviewed_by)
    WHERE reviewed_by IS NOT NULL;

CREATE INDEX idx_delegated_realm_admins_granted_by
    ON delegated_realm_admins (granted_by_user_id)
    WHERE granted_by_user_id IS NOT NULL;

-- 7. Drop Verified Redundant Prefix Indexes (P2-10)
DROP INDEX IF EXISTS idx_user_sessions_session_id;
DROP INDEX IF EXISTS idx_oauth2_resource_servers_realm_id;
DROP INDEX IF EXISTS idx_organizations_realm_id;
DROP INDEX IF EXISTS idx_permissions_realm_id;
DROP INDEX IF EXISTS idx_role_permissions_realm_role;
DROP INDEX IF EXISTS idx_scim_tokens_realm_id;
