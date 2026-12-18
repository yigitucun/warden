CREATE TABLE oauth2_authorizations (
    id TEXT PRIMARY KEY,
    realm_id UUID NOT NULL,
    registered_client_id UUID NOT NULL,
    principal_name TEXT NOT NULL,
    authorization_grant_type TEXT NOT NULL,
    authorized_scopes TEXT,
    attributes TEXT,
    state TEXT,
    authorization_code_value TEXT,
    authorization_code_issued_at TIMESTAMPTZ,
    authorization_code_expires_at TIMESTAMPTZ,
    authorization_code_metadata TEXT,
    access_token_value TEXT,
    access_token_issued_at TIMESTAMPTZ,
    access_token_expires_at TIMESTAMPTZ,
    access_token_metadata TEXT,
    access_token_type TEXT,
    access_token_scopes TEXT,
    oidc_id_token_value TEXT,
    oidc_id_token_issued_at TIMESTAMPTZ,
    oidc_id_token_expires_at TIMESTAMPTZ,
    oidc_id_token_metadata TEXT,
    refresh_token_value TEXT,
    refresh_token_issued_at TIMESTAMPTZ,
    refresh_token_expires_at TIMESTAMPTZ,
    refresh_token_metadata TEXT,
    user_code_value TEXT,
    user_code_issued_at TIMESTAMPTZ,
    user_code_expires_at TIMESTAMPTZ,
    user_code_metadata TEXT,
    device_code_value TEXT,
    device_code_issued_at TIMESTAMPTZ,
    device_code_expires_at TIMESTAMPTZ,
    device_code_metadata TEXT,
    CONSTRAINT fk_oauth2_authorizations_realm FOREIGN KEY (realm_id) REFERENCES realms (id),
    CONSTRAINT fk_oauth2_authorizations_client FOREIGN KEY (realm_id, registered_client_id)
        REFERENCES oauth2_clients (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_oauth2_authorizations_realm_id ON oauth2_authorizations (realm_id);
CREATE INDEX idx_oauth2_authorizations_realm_client ON oauth2_authorizations (realm_id, registered_client_id);
CREATE INDEX idx_oauth2_authorizations_realm_state ON oauth2_authorizations (realm_id, state)
    WHERE state IS NOT NULL;
CREATE INDEX idx_oauth2_authorizations_realm_auth_code ON oauth2_authorizations (realm_id, authorization_code_value)
    WHERE authorization_code_value IS NOT NULL;
CREATE INDEX idx_oauth2_authorizations_realm_access_token ON oauth2_authorizations (realm_id, access_token_value)
    WHERE access_token_value IS NOT NULL;
CREATE INDEX idx_oauth2_authorizations_realm_refresh_token ON oauth2_authorizations (realm_id, refresh_token_value)
    WHERE refresh_token_value IS NOT NULL;
CREATE INDEX idx_oauth2_authorizations_realm_id_token ON oauth2_authorizations (realm_id, oidc_id_token_value)
    WHERE oidc_id_token_value IS NOT NULL;
CREATE INDEX idx_oauth2_authorizations_realm_user_code ON oauth2_authorizations (realm_id, user_code_value)
    WHERE user_code_value IS NOT NULL;
CREATE INDEX idx_oauth2_authorizations_realm_device_code ON oauth2_authorizations (realm_id, device_code_value)
    WHERE device_code_value IS NOT NULL;

CREATE TABLE oauth2_authorization_consents (
    realm_id UUID NOT NULL,
    registered_client_id UUID NOT NULL,
    principal_name TEXT NOT NULL,
    authorities TEXT NOT NULL,
    PRIMARY KEY (realm_id, registered_client_id, principal_name),
    CONSTRAINT fk_oauth2_authorization_consents_realm FOREIGN KEY (realm_id) REFERENCES realms (id),
    CONSTRAINT fk_oauth2_authorization_consents_client FOREIGN KEY (realm_id, registered_client_id)
        REFERENCES oauth2_clients (realm_id, id) ON DELETE CASCADE
);
