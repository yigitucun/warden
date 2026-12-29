-- Fine-grained Role -> Permission RBAC (strictly realm-scoped with composite FKs)

CREATE TABLE permissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    name VARCHAR(128) NOT NULL,
    description VARCHAR(500),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_permissions_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT uq_permissions_realm_name UNIQUE (realm_id, name),
    CONSTRAINT uq_permissions_realm_id UNIQUE (realm_id, id)
);

CREATE INDEX idx_permissions_realm_id ON permissions (realm_id);

CREATE TABLE role_permissions (
    realm_id UUID NOT NULL,
    role_id UUID NOT NULL,
    permission_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (realm_id, role_id, permission_id),
    CONSTRAINT fk_role_permissions_role FOREIGN KEY (realm_id, role_id) REFERENCES roles (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_role_permissions_permission FOREIGN KEY (realm_id, permission_id) REFERENCES permissions (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_role_permissions_realm_role ON role_permissions (realm_id, role_id);
CREATE INDEX idx_role_permissions_realm_permission ON role_permissions (realm_id, permission_id);
