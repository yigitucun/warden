ALTER TABLE user_groups
    ADD COLUMN realm_id UUID;

UPDATE user_groups ug
SET realm_id = g.realm_id
FROM groups g
WHERE g.id = ug.group_id;

ALTER TABLE user_groups
    ALTER COLUMN realm_id SET NOT NULL;

ALTER TABLE user_groups
    DROP CONSTRAINT fk_user_groups_user,
    DROP CONSTRAINT fk_user_groups_group,
    ADD CONSTRAINT fk_user_groups_user
        FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE,
    ADD CONSTRAINT fk_user_groups_group
        FOREIGN KEY (realm_id, group_id) REFERENCES groups (realm_id, id) ON DELETE CASCADE;

CREATE INDEX idx_user_groups_realm_user ON user_groups (realm_id, user_id);
CREATE INDEX idx_user_groups_realm_group ON user_groups (realm_id, group_id);

ALTER TABLE group_roles
    ADD COLUMN realm_id UUID;

UPDATE group_roles gr
SET realm_id = g.realm_id
FROM groups g
WHERE g.id = gr.group_id;

ALTER TABLE group_roles
    ALTER COLUMN realm_id SET NOT NULL;

ALTER TABLE group_roles
    DROP CONSTRAINT fk_group_roles_group,
    DROP CONSTRAINT fk_group_roles_role,
    ADD CONSTRAINT fk_group_roles_group
        FOREIGN KEY (realm_id, group_id) REFERENCES groups (realm_id, id) ON DELETE CASCADE,
    ADD CONSTRAINT fk_group_roles_role
        FOREIGN KEY (realm_id, role_id) REFERENCES roles (realm_id, id) ON DELETE CASCADE;

CREATE INDEX idx_group_roles_realm_group ON group_roles (realm_id, group_id);
CREATE INDEX idx_group_roles_realm_role ON group_roles (realm_id, role_id);
