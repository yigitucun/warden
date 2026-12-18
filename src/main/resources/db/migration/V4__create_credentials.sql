CREATE TABLE credentials (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    user_id UUID NOT NULL,
    type TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_credentials_realm FOREIGN KEY (realm_id) REFERENCES realms (id),
    CONSTRAINT fk_credentials_user FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT uq_credentials_realm_user_type UNIQUE (realm_id, user_id, type)
);

CREATE INDEX idx_credentials_realm_id ON credentials (realm_id);
CREATE INDEX idx_credentials_user_id ON credentials (user_id);
