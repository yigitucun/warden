ALTER TABLE realm_attack_protection
    ADD COLUMN bot_provider VARCHAR(24) NOT NULL DEFAULT 'TURNSTILE',
    ADD COLUMN altcha_difficulty INTEGER NOT NULL DEFAULT 50000,
    ADD COLUMN altcha_challenge_ttl_seconds INTEGER NOT NULL DEFAULT 300;

ALTER TABLE realm_attack_protection
    ADD CONSTRAINT chk_rap_bot_provider
        CHECK (bot_provider IN ('TURNSTILE', 'ALTCHA', 'RECAPTCHA_V2', 'HCAPTCHA')),
    ADD CONSTRAINT chk_rap_altcha_difficulty
        CHECK (altcha_difficulty >= 1000 AND altcha_difficulty <= 1000000),
    ADD CONSTRAINT chk_rap_altcha_ttl
        CHECK (altcha_challenge_ttl_seconds >= 30 AND altcha_challenge_ttl_seconds <= 1800);
