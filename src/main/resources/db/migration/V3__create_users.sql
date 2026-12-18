CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL,
    username TEXT NOT NULL,
    email TEXT,
    first_name TEXT,
    last_name TEXT,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_users_realm FOREIGN KEY (realm_id) REFERENCES realms (id),
    CONSTRAINT uq_users_realm_username UNIQUE (realm_id, username),
    CONSTRAINT uq_users_realm_email UNIQUE (realm_id, email),
    CONSTRAINT uq_users_realm_id UNIQUE (realm_id, id)
);

CREATE INDEX idx_users_realm_id ON users (realm_id);
CREATE INDEX idx_users_username ON users (username);
CREATE INDEX idx_users_email ON users (email);
