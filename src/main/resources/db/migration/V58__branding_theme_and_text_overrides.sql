ALTER TABLE realm_branding
    ADD COLUMN theme_config JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN text_overrides JSONB NOT NULL DEFAULT '{}'::jsonb;
