CREATE TABLE audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID,
    actor_user_id UUID,
    actor_username TEXT,
    action TEXT NOT NULL,
    target_type TEXT,
    target_id TEXT,
    ip_address TEXT,
    user_agent TEXT,
    details TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_audit_logs_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE SET NULL
);

CREATE INDEX idx_audit_logs_realm_created_at ON audit_logs (realm_id, created_at DESC);
CREATE INDEX idx_audit_logs_action ON audit_logs (action);
