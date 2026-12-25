CREATE TABLE oauth2_client_connections (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    registered_client_id UUID NOT NULL,
    connection_type TEXT NOT NULL,
    idp_id UUID,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_oauth2_client_connections_realm
        FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT fk_oauth2_client_connections_client
        FOREIGN KEY (realm_id, registered_client_id) REFERENCES oauth2_clients (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_oauth2_client_connections_idp
        FOREIGN KEY (realm_id, idp_id) REFERENCES realm_identity_providers (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_oauth2_client_connections_type
        CHECK (connection_type IN ('PASSWORD', 'PASSKEY', 'IDP')),
    CONSTRAINT chk_oauth2_client_connections_idp_consistency
        CHECK (
            (connection_type = 'IDP' AND idp_id IS NOT NULL)
            OR (connection_type <> 'IDP' AND idp_id IS NULL)
        )
);

CREATE UNIQUE INDEX uq_oauth2_client_connections_non_idp
    ON oauth2_client_connections (registered_client_id, connection_type)
    WHERE idp_id IS NULL;

CREATE UNIQUE INDEX uq_oauth2_client_connections_idp
    ON oauth2_client_connections (registered_client_id, idp_id)
    WHERE idp_id IS NOT NULL;

CREATE INDEX idx_oauth2_client_connections_realm_client
    ON oauth2_client_connections (realm_id, registered_client_id);

CREATE INDEX idx_oauth2_client_connections_realm_idp
    ON oauth2_client_connections (realm_id, idp_id)
    WHERE idp_id IS NOT NULL;
