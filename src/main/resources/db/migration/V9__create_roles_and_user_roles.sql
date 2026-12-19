CREATE TABLE roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_roles_realm FOREIGN KEY (realm_id) REFERENCES realms (id),
    CONSTRAINT uq_roles_realm_name UNIQUE (realm_id, name),
    CONSTRAINT uq_roles_realm_id UNIQUE (realm_id, id)
);

CREATE INDEX idx_roles_realm_id ON roles (realm_id);

CREATE TABLE user_roles (
    user_id UUID NOT NULL,
    role_id UUID NOT NULL,
    realm_id UUID NOT NULL,
    assigned_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_id, role_id),
    CONSTRAINT fk_user_roles_user FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_user_roles_role FOREIGN KEY (realm_id, role_id) REFERENCES roles (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_user_roles_realm_user ON user_roles (realm_id, user_id);
CREATE INDEX idx_user_roles_realm_role ON user_roles (realm_id, role_id);
