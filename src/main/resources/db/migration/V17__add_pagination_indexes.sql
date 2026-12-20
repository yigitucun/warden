CREATE INDEX IF NOT EXISTS idx_users_realm_created_at
    ON users (realm_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_realm_action_created_at
    ON audit_logs (realm_id, action, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_user_sessions_realm_active_created_id
    ON user_sessions (realm_id, created_at DESC, id DESC)
    WHERE revoked_at IS NULL;
