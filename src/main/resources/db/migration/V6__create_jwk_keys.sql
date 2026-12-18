CREATE TABLE jwk_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    kid TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    public_jwk TEXT NOT NULL,
    encrypted_private_jwk TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    rotated_at TIMESTAMPTZ,
    CONSTRAINT fk_jwk_keys_realm FOREIGN KEY (realm_id) REFERENCES realms (id),
    CONSTRAINT uq_jwk_keys_realm_kid UNIQUE (realm_id, kid)
);

CREATE INDEX idx_jwk_keys_realm_id ON jwk_keys (realm_id);
CREATE INDEX idx_jwk_keys_realm_active ON jwk_keys (realm_id, active);
