-- HA retention cleanup and outbox pagination indexes.

CREATE INDEX idx_utd_revoked_at
    ON user_trusted_devices (revoked_at)
    WHERE revoked_at IS NOT NULL;

CREATE INDEX idx_webhook_deliveries_pending_created_at
    ON webhook_deliveries (created_at)
    WHERE status IN ('PENDING', 'FAILED');

CREATE INDEX idx_oidc_bcl_deliveries_realm_created_id
    ON oidc_backchannel_logout_deliveries (realm_id, created_at DESC, id DESC);

DROP INDEX IF EXISTS idx_oidc_bcl_deliveries_realm_created;
