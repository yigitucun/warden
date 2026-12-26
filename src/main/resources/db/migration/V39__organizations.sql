-- Warden v1.0.0: Full B2B Organizations, org-scoped roles, members, groups,
-- connections, applications, domains (DNS TXT verification & discovery),
-- M2M access, client login experience, and organization invitations.

CREATE TABLE organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    public_id VARCHAR(24) NOT NULL,
    realm_id UUID NOT NULL,
    name VARCHAR(64) NOT NULL,
    display_name VARCHAR(120) NOT NULL,
    logo_url TEXT,
    primary_color VARCHAR(7),
    page_background_color VARCHAR(7),
    third_party_access_policy VARCHAR(16) NOT NULL DEFAULT 'BLOCK',
    per_app_access_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_organizations_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT uq_organizations_public_id UNIQUE (public_id),
    CONSTRAINT uq_organizations_realm_name UNIQUE (realm_id, name),
    CONSTRAINT uq_organizations_realm_id UNIQUE (realm_id, id),
    CONSTRAINT chk_organizations_public_id CHECK (public_id ~ '^org_[0-9A-Za-z]{16}$'),
    CONSTRAINT chk_organizations_name CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
    CONSTRAINT chk_organizations_display_name CHECK (char_length(btrim(display_name)) BETWEEN 1 AND 120),
    CONSTRAINT chk_organizations_logo_url CHECK (logo_url IS NULL OR char_length(logo_url) <= 2048),
    CONSTRAINT chk_organizations_primary_color CHECK (primary_color IS NULL OR primary_color ~ '^#[0-9a-fA-F]{6}$'),
    CONSTRAINT chk_organizations_page_bg_color CHECK (page_background_color IS NULL OR page_background_color ~ '^#[0-9a-fA-F]{6}$'),
    CONSTRAINT chk_organizations_third_party_policy CHECK (third_party_access_policy IN ('BLOCK', 'ALLOW'))
);

CREATE INDEX idx_organizations_realm_id ON organizations (realm_id);
CREATE INDEX idx_organizations_realm_name ON organizations (realm_id, name);
CREATE INDEX idx_organizations_realm_public_id ON organizations (realm_id, public_id);

CREATE TABLE organization_metadata (
    organization_id UUID NOT NULL,
    realm_id UUID NOT NULL,
    meta_key VARCHAR(64) NOT NULL,
    meta_value VARCHAR(255) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (organization_id, meta_key),
    CONSTRAINT fk_org_metadata_org FOREIGN KEY (realm_id, organization_id) REFERENCES organizations (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_org_metadata_key CHECK (char_length(btrim(meta_key)) BETWEEN 1 AND 64),
    CONSTRAINT chk_org_metadata_value CHECK (char_length(meta_value) <= 255)
);

CREATE INDEX idx_org_metadata_realm_org ON organization_metadata (realm_id, organization_id);

CREATE TABLE organization_roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    name VARCHAR(64) NOT NULL,
    description VARCHAR(255),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_org_roles_org FOREIGN KEY (realm_id, organization_id) REFERENCES organizations (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT uq_org_roles_org_name UNIQUE (organization_id, name),
    CONSTRAINT uq_org_roles_realm_org_id UNIQUE (realm_id, organization_id, id),
    CONSTRAINT chk_org_roles_name CHECK (char_length(btrim(name)) BETWEEN 1 AND 64),
    CONSTRAINT chk_org_roles_description CHECK (description IS NULL OR char_length(description) <= 255)
);

CREATE INDEX idx_org_roles_realm_org ON organization_roles (realm_id, organization_id);

CREATE TABLE organization_members (
    realm_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    user_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (organization_id, user_id),
    CONSTRAINT uq_org_members_realm_org_user UNIQUE (realm_id, organization_id, user_id),
    CONSTRAINT fk_org_members_org FOREIGN KEY (realm_id, organization_id) REFERENCES organizations (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_org_members_user FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_org_members_realm_org ON organization_members (realm_id, organization_id);
CREATE INDEX idx_org_members_realm_user ON organization_members (realm_id, user_id);

CREATE TABLE organization_member_roles (
    realm_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    user_id UUID NOT NULL,
    role_id UUID NOT NULL,
    assigned_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (organization_id, user_id, role_id),
    CONSTRAINT fk_org_member_roles_member FOREIGN KEY (realm_id, organization_id, user_id)
        REFERENCES organization_members (realm_id, organization_id, user_id) ON DELETE CASCADE,
    CONSTRAINT fk_org_member_roles_role FOREIGN KEY (realm_id, organization_id, role_id)
        REFERENCES organization_roles (realm_id, organization_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_org_member_roles_org_role ON organization_member_roles (organization_id, role_id);

CREATE TABLE organization_groups (
    realm_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    group_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (organization_id, group_id),
    CONSTRAINT uq_org_groups_realm_org_group UNIQUE (realm_id, organization_id, group_id),
    CONSTRAINT fk_org_groups_org FOREIGN KEY (realm_id, organization_id) REFERENCES organizations (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_org_groups_group FOREIGN KEY (realm_id, group_id) REFERENCES groups (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_org_groups_realm_org ON organization_groups (realm_id, organization_id);
CREATE INDEX idx_org_groups_realm_group ON organization_groups (realm_id, group_id);

CREATE TABLE organization_group_roles (
    realm_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    group_id UUID NOT NULL,
    role_id UUID NOT NULL,
    assigned_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (organization_id, group_id, role_id),
    CONSTRAINT fk_org_group_roles_group FOREIGN KEY (realm_id, organization_id, group_id)
        REFERENCES organization_groups (realm_id, organization_id, group_id) ON DELETE CASCADE,
    CONSTRAINT fk_org_group_roles_role FOREIGN KEY (realm_id, organization_id, role_id)
        REFERENCES organization_roles (realm_id, organization_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_org_group_roles_org_role ON organization_group_roles (organization_id, role_id);

CREATE TABLE organization_connections (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    connection_type VARCHAR(16) NOT NULL,
    idp_id UUID,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_org_connections_org FOREIGN KEY (realm_id, organization_id) REFERENCES organizations (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_org_connections_idp FOREIGN KEY (realm_id, idp_id) REFERENCES realm_identity_providers (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_org_connections_type CHECK (connection_type IN ('PASSWORD', 'PASSKEY', 'IDP')),
    CONSTRAINT chk_org_connections_idp_consistency CHECK (
        (connection_type = 'IDP' AND idp_id IS NOT NULL)
        OR (connection_type <> 'IDP' AND idp_id IS NULL)
    )
);

CREATE UNIQUE INDEX uq_org_connections_non_idp
    ON organization_connections (organization_id, connection_type)
    WHERE idp_id IS NULL;

CREATE UNIQUE INDEX uq_org_connections_idp
    ON organization_connections (organization_id, idp_id)
    WHERE idp_id IS NOT NULL;

CREATE INDEX idx_org_connections_realm_org ON organization_connections (realm_id, organization_id);
CREATE INDEX idx_org_connections_realm_idp ON organization_connections (realm_id, idp_id) WHERE idp_id IS NOT NULL;

CREATE TABLE organization_applications (
    realm_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    registered_client_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (organization_id, registered_client_id),
    CONSTRAINT fk_org_apps_org FOREIGN KEY (realm_id, organization_id) REFERENCES organizations (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_org_apps_client FOREIGN KEY (realm_id, registered_client_id) REFERENCES oauth2_clients (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_org_apps_realm_org ON organization_applications (realm_id, organization_id);
CREATE INDEX idx_org_apps_realm_client ON organization_applications (realm_id, registered_client_id);

CREATE TABLE organization_domains (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    domain VARCHAR(253) NOT NULL,
    verification_token VARCHAR(128) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'PENDING',
    discovery_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    last_checked_at TIMESTAMPTZ,
    verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_org_domains_org FOREIGN KEY (realm_id, organization_id) REFERENCES organizations (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT uq_org_domains_org_domain UNIQUE (organization_id, domain),
    CONSTRAINT chk_org_domains_status CHECK (status IN ('PENDING', 'VERIFIED', 'FAILED')),
    CONSTRAINT chk_org_domains_discovery_verified CHECK (NOT discovery_enabled OR status = 'VERIFIED'),
    CONSTRAINT chk_org_domains_domain_len CHECK (char_length(btrim(domain)) BETWEEN 1 AND 253)
);

CREATE UNIQUE INDEX uq_org_domains_realm_verified_domain
    ON organization_domains (realm_id, domain)
    WHERE status = 'VERIFIED';

CREATE INDEX idx_org_domains_realm_org ON organization_domains (realm_id, organization_id);

CREATE INDEX idx_org_domains_realm_discovery
    ON organization_domains (realm_id, domain)
    WHERE status = 'VERIFIED' AND discovery_enabled = TRUE;

CREATE TABLE organization_m2m_access (
    realm_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    registered_client_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (organization_id, registered_client_id),
    CONSTRAINT fk_org_m2m_org FOREIGN KEY (realm_id, organization_id) REFERENCES organizations (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_org_m2m_client FOREIGN KEY (realm_id, registered_client_id) REFERENCES oauth2_clients (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_org_m2m_realm_org ON organization_m2m_access (realm_id, organization_id);
CREATE INDEX idx_org_m2m_realm_client ON organization_m2m_access (realm_id, registered_client_id);

ALTER TABLE oauth2_clients
    ADD COLUMN login_experience VARCHAR(24) NOT NULL DEFAULT 'INDIVIDUALS',
    ADD COLUMN allow_any_org_m2m BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN show_org_prompt BOOLEAN NOT NULL DEFAULT FALSE,
    ADD CONSTRAINT chk_oauth2_clients_login_experience
        CHECK (login_experience IN ('INDIVIDUALS', 'BUSINESS_USERS', 'BOTH'));

ALTER TABLE user_invitations
    ADD COLUMN organization_id UUID,
    ADD COLUMN connection_key VARCHAR(128);

ALTER TABLE user_invitations
    ADD CONSTRAINT fk_user_invitations_organization
        FOREIGN KEY (realm_id, organization_id) REFERENCES organizations (realm_id, id) ON DELETE CASCADE;

CREATE INDEX idx_user_invitations_realm_org_created
    ON user_invitations (realm_id, organization_id, created_at DESC, id DESC)
    WHERE organization_id IS NOT NULL;

CREATE TABLE user_invitation_org_roles (
    invitation_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    role_id UUID NOT NULL,
    realm_id UUID NOT NULL,
    PRIMARY KEY (invitation_id, role_id),
    CONSTRAINT fk_ui_org_roles_inv FOREIGN KEY (realm_id, invitation_id)
        REFERENCES user_invitations (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_ui_org_roles_role FOREIGN KEY (realm_id, organization_id, role_id)
        REFERENCES organization_roles (realm_id, organization_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_user_invitation_org_roles_realm_inv
    ON user_invitation_org_roles (realm_id, invitation_id);

-- Update untouched factory-default USER_INVITATION templates to surface organization name when present.
UPDATE realm_email_templates
SET body_html = replace(
        body_html,
        '<p style="margin:0;font-size:14px;line-height:1.6;color:#3f3f46;">Assigned roles: <strong>{{ roles.name }}</strong></p>',
        '<p style="margin:0 0 8px 0;font-size:14px;line-height:1.6;color:#3f3f46;">Organization: <strong>{{ organization.display_name }}</strong></p>' || chr(10) ||
        '            <p style="margin:0;font-size:14px;line-height:1.6;color:#3f3f46;">Assigned roles: <strong>{{ roles.name }}</strong></p>'
    ),
    body_text = replace(
        body_text,
        'Assigned roles: {{ roles.name }}',
        'Organization: {{ organization.display_name }}' || chr(10) || 'Assigned roles: {{ roles.name }}'
    ),
    updated_at = now()
WHERE template_key = 'USER_INVITATION'
  AND body_html LIKE '%Assigned roles: <strong>{{ roles.name }}</strong>%'
  AND body_html NOT LIKE '%organization.display_name%';
