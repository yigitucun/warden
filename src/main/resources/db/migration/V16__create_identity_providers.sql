CREATE TABLE realm_identity_providers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    provider_type TEXT NOT NULL,
    alias TEXT NOT NULL,
    display_name TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    client_id TEXT NOT NULL,
    encrypted_client_secret TEXT NOT NULL,
    scopes TEXT NOT NULL,
    auto_create_users BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_realm_identity_providers_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT uq_realm_identity_providers_realm_alias UNIQUE (realm_id, alias),
    CONSTRAINT uq_realm_identity_providers_realm_id UNIQUE (realm_id, id),
    CONSTRAINT chk_realm_identity_providers_type CHECK (provider_type IN ('GOOGLE', 'GITHUB'))
);

CREATE INDEX idx_realm_identity_providers_realm_id ON realm_identity_providers (realm_id);

CREATE TABLE user_federated_identities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    user_id UUID NOT NULL,
    provider_id UUID NOT NULL,
    external_user_id TEXT NOT NULL,
    external_email TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_user_federated_identities_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT fk_user_federated_identities_user FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_user_federated_identities_provider FOREIGN KEY (realm_id, provider_id) REFERENCES realm_identity_providers (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT uq_user_federated_identities_external UNIQUE (realm_id, provider_id, external_user_id)
);

CREATE INDEX idx_user_federated_identities_realm_user ON user_federated_identities (realm_id, user_id);
