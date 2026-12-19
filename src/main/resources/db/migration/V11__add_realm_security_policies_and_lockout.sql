ALTER TABLE realms
    ADD COLUMN password_min_length INTEGER NOT NULL DEFAULT 8,
    ADD COLUMN password_require_uppercase BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN password_require_lowercase BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN password_require_digit BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN password_require_special BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN brute_force_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN max_login_failures INTEGER NOT NULL DEFAULT 5,
    ADD COLUMN lockout_duration_seconds INTEGER NOT NULL DEFAULT 900,
    ADD CONSTRAINT chk_realms_password_min_length CHECK (password_min_length >= 8 AND password_min_length <= 128),
    ADD CONSTRAINT chk_realms_max_login_failures CHECK (max_login_failures >= 1 AND max_login_failures <= 100),
    ADD CONSTRAINT chk_realms_lockout_duration_seconds CHECK (lockout_duration_seconds >= 60 AND lockout_duration_seconds <= 86400);

ALTER TABLE users
    ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN locked_until TIMESTAMPTZ,
    ADD CONSTRAINT chk_users_failed_login_attempts CHECK (failed_login_attempts >= 0);

CREATE INDEX idx_users_realm_locked_until ON users (realm_id, locked_until) WHERE locked_until IS NOT NULL;
