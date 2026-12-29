-- Delegated Realm Admin (REALM_ADMIN & REALM_VIEWER)
-- Users granted delegated access must belong to the master realm and target_realm_id must never be master (enforced in application layer).

CREATE TABLE delegated_realm_admins (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL,
    target_realm_id UUID NOT NULL,
    access_level VARCHAR(32) NOT NULL CHECK (access_level IN ('REALM_ADMIN', 'REALM_VIEWER')),
    granted_by_user_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_delegated_realm_admins_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_delegated_realm_admins_target_realm FOREIGN KEY (target_realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT fk_delegated_realm_admins_granted_by FOREIGN KEY (granted_by_user_id) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT uq_delegated_realm_admins_user_target_realm UNIQUE (user_id, target_realm_id)
);

CREATE INDEX idx_delegated_realm_admins_user_id ON delegated_realm_admins (user_id);
CREATE INDEX idx_delegated_realm_admins_target_realm_id ON delegated_realm_admins (target_realm_id);
