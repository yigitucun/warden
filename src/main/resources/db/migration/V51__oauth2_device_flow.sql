-- Warden v1.4.0 Slice 2: OAuth2 Device Authorization Grant (RFC 8628)

-- Note: oauth2_authorizations already contains user_code_*, device_code_*, user_code_hash,
-- device_code_hash, and realm-scoped partial indexes from V7 and V41.
-- Add server-side polling backoff and explicit denial tracking for multi-node RFC 8628 §3.5.
ALTER TABLE oauth2_authorizations
    ADD COLUMN device_last_polled_at TIMESTAMPTZ,
    ADD COLUMN device_polling_interval_seconds INT,
    ADD COLUMN device_denied BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE oauth2_authorizations
    ADD CONSTRAINT chk_oauth2_authorizations_device_polling_interval
        CHECK (device_polling_interval_seconds IS NULL OR device_polling_interval_seconds BETWEEN 1 AND 60);

-- Realm-level RFC 8628 device flow defaults (backwards compatible for all existing realms).
ALTER TABLE realms
    ADD COLUMN device_code_ttl_seconds INT NOT NULL DEFAULT 600,
    ADD COLUMN device_polling_interval_seconds INT NOT NULL DEFAULT 5;

ALTER TABLE realms
    ADD CONSTRAINT chk_realms_device_code_ttl_seconds
        CHECK (device_code_ttl_seconds BETWEEN 60 AND 1800),
    ADD CONSTRAINT chk_realms_device_polling_interval_seconds
        CHECK (device_polling_interval_seconds BETWEEN 1 AND 60);
