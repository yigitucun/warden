-- Warden v0.7.0 Phase 1: Attack protection settings, security event rollup buckets,
-- persistent security alerts, and temporary/manual IP blocklist.

ALTER TABLE users
    ADD COLUMN last_failed_login_at TIMESTAMPTZ;

CREATE TABLE realm_attack_protection (
    realm_id UUID PRIMARY KEY REFERENCES realms(id) ON DELETE CASCADE,
    brute_force_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    max_failed_attempts INT NOT NULL DEFAULT 5,
    failure_window_seconds INT NOT NULL DEFAULT 900,
    lockout_duration_seconds INT NOT NULL DEFAULT 900,
    ip_throttle_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    ip_distinct_usernames_threshold INT NOT NULL DEFAULT 10,
    ip_max_failed_attempts INT NOT NULL DEFAULT 20,
    ip_throttle_window_seconds INT NOT NULL DEFAULT 600,
    ip_block_duration_seconds INT NOT NULL DEFAULT 900,
    hibp_mode VARCHAR(16) NOT NULL DEFAULT 'OFF',
    hibp_timeout_ms INT NOT NULL DEFAULT 2000,
    hibp_fail_open BOOLEAN NOT NULL DEFAULT TRUE,
    turnstile_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    turnstile_site_key VARCHAR(255),
    turnstile_secret_key_encrypted TEXT,
    turnstile_mode VARCHAR(24) NOT NULL DEFAULT 'AFTER_FAILURES',
    turnstile_failure_threshold INT NOT NULL DEFAULT 3,
    turnstile_protect_login BOOLEAN NOT NULL DEFAULT TRUE,
    turnstile_protect_signup BOOLEAN NOT NULL DEFAULT TRUE,
    turnstile_protect_password_reset BOOLEAN NOT NULL DEFAULT TRUE,
    turnstile_fail_open BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_rap_max_failed_attempts CHECK (max_failed_attempts BETWEEN 1 AND 100),
    CONSTRAINT chk_rap_failure_window_seconds CHECK (failure_window_seconds BETWEEN 60 AND 86400),
    CONSTRAINT chk_rap_lockout_duration_seconds CHECK (lockout_duration_seconds BETWEEN 60 AND 86400),
    CONSTRAINT chk_rap_ip_distinct_usernames_threshold CHECK (ip_distinct_usernames_threshold BETWEEN 2 AND 1000),
    CONSTRAINT chk_rap_ip_max_failed_attempts CHECK (ip_max_failed_attempts BETWEEN 2 AND 10000),
    CONSTRAINT chk_rap_ip_throttle_window_seconds CHECK (ip_throttle_window_seconds BETWEEN 60 AND 86400),
    CONSTRAINT chk_rap_ip_block_duration_seconds CHECK (ip_block_duration_seconds BETWEEN 60 AND 604800),
    CONSTRAINT chk_rap_hibp_mode CHECK (hibp_mode IN ('OFF', 'WARN', 'BLOCK')),
    CONSTRAINT chk_rap_hibp_timeout_ms CHECK (hibp_timeout_ms BETWEEN 200 AND 15000),
    CONSTRAINT chk_rap_turnstile_mode CHECK (turnstile_mode IN ('ALWAYS', 'AFTER_FAILURES')),
    CONSTRAINT chk_rap_turnstile_failure_threshold CHECK (turnstile_failure_threshold BETWEEN 1 AND 100)
);

-- Backfill defaults for all existing realms, preserving current brute-force lockout configuration.
INSERT INTO realm_attack_protection (
    realm_id,
    brute_force_enabled,
    max_failed_attempts,
    failure_window_seconds,
    lockout_duration_seconds,
    updated_at
)
SELECT
    id,
    brute_force_enabled,
    max_login_failures,
    lockout_duration_seconds,
    lockout_duration_seconds,
    COALESCE(updated_at, now())
FROM realms
ON CONFLICT (realm_id) DO NOTHING;

CREATE TABLE security_metric_buckets (
    realm_id UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    bucket_hour TIMESTAMPTZ NOT NULL,
    event_type VARCHAR(48) NOT NULL,
    client_key VARCHAR(128) NOT NULL DEFAULT '',
    connection_key VARCHAR(64) NOT NULL DEFAULT '',
    event_count BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (realm_id, bucket_hour, event_type, client_key, connection_key),
    CONSTRAINT chk_smb_event_type CHECK (event_type IN (
        'LOGIN_SUCCESS',
        'LOGIN_FAILURE',
        'SIGNUP_SUCCESS',
        'SIGNUP_FAILURE',
        'BRUTE_FORCE_LOCKOUT',
        'IP_THROTTLE_BLOCK',
        'BREACHED_PASSWORD_WARN',
        'BREACHED_PASSWORD_BLOCK',
        'BOT_CHECK_FAILURE',
        'MFA_FAILURE'
    )),
    CONSTRAINT chk_smb_event_count CHECK (event_count >= 0)
);

CREATE INDEX idx_security_metric_buckets_realm_hour
    ON security_metric_buckets (realm_id, bucket_hour DESC);

CREATE INDEX idx_security_metric_buckets_realm_type_hour
    ON security_metric_buckets (realm_id, event_type, bucket_hour DESC);

CREATE INDEX idx_security_metric_buckets_bucket_hour
    ON security_metric_buckets (bucket_hour);

CREATE TABLE security_alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    alert_type VARCHAR(48) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'OPEN',
    title VARCHAR(255) NOT NULL,
    summary TEXT,
    subject_username VARCHAR(255),
    source_ip VARCHAR(64),
    client_key VARCHAR(128),
    metadata_json TEXT,
    occurrence_count BIGINT NOT NULL DEFAULT 1,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    acknowledged_by VARCHAR(255),
    acknowledged_at TIMESTAMPTZ,
    resolved_by VARCHAR(255),
    resolved_at TIMESTAMPTZ,
    CONSTRAINT chk_sa_severity CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    CONSTRAINT chk_sa_status CHECK (status IN ('OPEN', 'ACKNOWLEDGED', 'RESOLVED')),
    CONSTRAINT chk_sa_occurrence_count CHECK (occurrence_count >= 1)
);

CREATE INDEX idx_security_alerts_realm_status_last_seen
    ON security_alerts (realm_id, status, last_seen_at DESC);

CREATE INDEX idx_security_alerts_dedup_open
    ON security_alerts (
        realm_id,
        alert_type,
        COALESCE(source_ip, ''),
        COALESCE(subject_username, ''),
        last_seen_at DESC
    )
    WHERE status = 'OPEN';

CREATE INDEX idx_security_alerts_resolved_at
    ON security_alerts (resolved_at)
    WHERE status = 'RESOLVED' AND resolved_at IS NOT NULL;

CREATE TABLE security_ip_blocks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    ip_address VARCHAR(64) NOT NULL,
    reason TEXT,
    alert_type VARCHAR(48),
    source VARCHAR(16) NOT NULL DEFAULT 'AUTO',
    expires_at TIMESTAMPTZ,
    created_by VARCHAR(255),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_sib_source CHECK (source IN ('AUTO', 'MANUAL'))
);

CREATE UNIQUE INDEX uq_security_ip_blocks_realm_ip
    ON security_ip_blocks (realm_id, ip_address);

CREATE INDEX idx_security_ip_blocks_expires_at
    ON security_ip_blocks (expires_at)
    WHERE expires_at IS NOT NULL;
