-- Warden v0.7.0 Phase 1.5: Refine attack protection policies with monitoring mode,
-- default/custom threshold presets, IP allowlists, per-flow Turnstile policies, and
-- per-flow HIBP controls. Preserves all V28 configuration via backfill.

ALTER TABLE realm_attack_protection
    ADD COLUMN ip_throttle_mode VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
    ADD COLUMN ip_throttle_use_custom BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN ip_throttle_allowlist TEXT NOT NULL DEFAULT '',
    ADD COLUMN brute_force_use_custom BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN brute_force_allowlist TEXT NOT NULL DEFAULT '',
    ADD COLUMN turnstile_ip_allowlist TEXT NOT NULL DEFAULT '',
    ADD COLUMN turnstile_login_policy VARCHAR(16) NOT NULL DEFAULT 'NEVER',
    ADD COLUMN turnstile_signup_policy VARCHAR(16) NOT NULL DEFAULT 'NEVER',
    ADD COLUMN turnstile_password_reset_policy VARCHAR(16) NOT NULL DEFAULT 'NEVER',
    ADD COLUMN hibp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN hibp_action VARCHAR(16) NOT NULL DEFAULT 'WARN',
    ADD COLUMN hibp_protect_signup BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN hibp_protect_password_reset BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN hibp_protect_password_change BOOLEAN NOT NULL DEFAULT TRUE,
    ADD CONSTRAINT chk_rap_ip_throttle_mode
        CHECK (ip_throttle_mode IN ('MONITORING', 'ACTIVE')),
    ADD CONSTRAINT chk_rap_turnstile_login_policy
        CHECK (turnstile_login_policy IN ('NEVER', 'AFTER_FAILURES', 'ALWAYS')),
    ADD CONSTRAINT chk_rap_turnstile_signup_policy
        CHECK (turnstile_signup_policy IN ('NEVER', 'AFTER_FAILURES', 'ALWAYS')),
    ADD CONSTRAINT chk_rap_turnstile_password_reset_policy
        CHECK (turnstile_password_reset_policy IN ('NEVER', 'AFTER_FAILURES', 'ALWAYS')),
    ADD CONSTRAINT chk_rap_hibp_action
        CHECK (hibp_action IN ('WARN', 'BLOCK'));

-- Backfill new authoritative policy columns from existing V28 columns.
UPDATE realm_attack_protection
SET ip_throttle_use_custom = (
        ip_distinct_usernames_threshold <> 10
        OR ip_max_failed_attempts <> 20
        OR ip_throttle_window_seconds <> 600
        OR ip_block_duration_seconds <> 900
    ),
    brute_force_use_custom = (
        max_failed_attempts <> 5
        OR failure_window_seconds <> 900
        OR lockout_duration_seconds <> 900
    ),
    turnstile_login_policy = CASE
        WHEN turnstile_enabled AND turnstile_protect_login THEN turnstile_mode
        ELSE 'NEVER'
    END,
    turnstile_signup_policy = CASE
        WHEN turnstile_enabled AND turnstile_protect_signup THEN turnstile_mode
        ELSE 'NEVER'
    END,
    turnstile_password_reset_policy = CASE
        WHEN turnstile_enabled AND turnstile_protect_password_reset THEN turnstile_mode
        ELSE 'NEVER'
    END,
    hibp_enabled = (hibp_mode <> 'OFF'),
    hibp_action = CASE
        WHEN hibp_mode = 'BLOCK' THEN 'BLOCK'
        ELSE 'WARN'
    END;
