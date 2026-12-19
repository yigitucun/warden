CREATE TABLE realm_smtp_settings (
    realm_id UUID PRIMARY KEY,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    host TEXT,
    port INTEGER NOT NULL DEFAULT 587,
    username TEXT,
    encrypted_password TEXT,
    from_address TEXT,
    from_name TEXT,
    starttls_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    ssl_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_realm_smtp_settings_realm FOREIGN KEY (realm_id) REFERENCES realms (id) ON DELETE CASCADE,
    CONSTRAINT chk_realm_smtp_settings_port CHECK (port >= 1 AND port <= 65535)
);
