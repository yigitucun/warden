ALTER TABLE realm_smtp_settings
    ADD COLUMN provider_type VARCHAR(24) NOT NULL DEFAULT 'SMTP',
    ADD COLUMN provider_region VARCHAR(64),
    ADD COLUMN provider_domain VARCHAR(255),
    ADD COLUMN api_key_encrypted TEXT;

ALTER TABLE realm_smtp_settings
    ADD CONSTRAINT chk_realm_smtp_provider_type
        CHECK (provider_type IN ('SMTP', 'RESEND', 'SENDGRID', 'MAILGUN', 'AMAZON_SES'));
