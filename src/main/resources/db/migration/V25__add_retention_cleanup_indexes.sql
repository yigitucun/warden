CREATE INDEX idx_audit_logs_created_at ON audit_logs (created_at);

CREATE INDEX idx_webhook_deliveries_terminal_created_at
    ON webhook_deliveries (created_at)
    WHERE status IN ('SUCCEEDED', 'DEAD');

CREATE INDEX idx_user_sessions_revoked_at
    ON user_sessions (revoked_at)
    WHERE revoked_at IS NOT NULL;

CREATE INDEX idx_user_sessions_last_accessed_at
    ON user_sessions (last_accessed_at);
