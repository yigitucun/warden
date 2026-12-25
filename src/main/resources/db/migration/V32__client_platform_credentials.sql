ALTER TABLE oauth2_clients
    ADD COLUMN application_type TEXT NOT NULL DEFAULT 'GENERIC',
    ADD COLUMN first_party BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN description TEXT,
    ADD COLUMN allowed_web_origins TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN application_login_uri TEXT,
    ADD COLUMN non_verifiable_callback_override BOOLEAN,
    ADD COLUMN jwk_set_url TEXT,
    ADD COLUMN token_endpoint_auth_signing_alg TEXT,
    ADD COLUMN x509_certificate_subject_dn TEXT,
    ADD CONSTRAINT chk_oauth2_clients_application_type
        CHECK (application_type IN ('REGULAR_WEB', 'SPA', 'NATIVE', 'M2M', 'GENERIC')),
    ADD CONSTRAINT chk_oauth2_clients_description_len
        CHECK (description IS NULL OR char_length(description) <= 140);

ALTER TABLE realms
    ADD COLUMN require_non_verifiable_callback_confirmation BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE oauth2_client_credentials (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    registered_client_id UUID NOT NULL,
    credential_type TEXT NOT NULL,
    label TEXT NOT NULL,
    secret_hash TEXT,
    secret_prefix TEXT,
    public_jwk_json TEXT,
    jwk_kid TEXT,
    cert_pem TEXT,
    cert_thumbprint_sha256 TEXT,
    cert_subject_dn TEXT,
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    created_by TEXT,
    CONSTRAINT fk_oauth2_client_credentials_realm
        FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT fk_oauth2_client_credentials_client
        FOREIGN KEY (realm_id, registered_client_id) REFERENCES oauth2_clients (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_oauth2_client_credentials_type
        CHECK (credential_type IN ('CLIENT_SECRET', 'PUBLIC_KEY_JWK', 'X509_CERT')),
    CONSTRAINT chk_oauth2_client_credentials_label
        CHECK (char_length(label) BETWEEN 1 AND 100)
);

CREATE INDEX idx_oauth2_client_credentials_realm_client
    ON oauth2_client_credentials (realm_id, registered_client_id);

CREATE INDEX idx_oauth2_client_credentials_active_lookup
    ON oauth2_client_credentials (realm_id, registered_client_id, credential_type)
    WHERE revoked_at IS NULL;

CREATE UNIQUE INDEX uq_oauth2_client_credentials_client_jwk_kid
    ON oauth2_client_credentials (realm_id, registered_client_id, jwk_kid)
    WHERE jwk_kid IS NOT NULL AND revoked_at IS NULL;

CREATE UNIQUE INDEX uq_oauth2_client_credentials_client_cert_thumbprint
    ON oauth2_client_credentials (realm_id, registered_client_id, cert_thumbprint_sha256)
    WHERE cert_thumbprint_sha256 IS NOT NULL AND revoked_at IS NULL;

INSERT INTO oauth2_client_credentials (
    realm_id, registered_client_id, credential_type, label, secret_hash, secret_prefix, created_at, created_by
)
SELECT c.realm_id, c.id, 'CLIENT_SECRET', 'Primary secret', c.client_secret_hash, NULL, c.created_at, 'migration'
FROM oauth2_clients c
WHERE c.client_secret_hash IS NOT NULL AND btrim(c.client_secret_hash) <> '';
