ALTER TABLE realm_identity_providers
    DROP CONSTRAINT IF EXISTS chk_realm_identity_providers_type;

ALTER TABLE realm_identity_providers
    ADD CONSTRAINT chk_realm_identity_providers_type
        CHECK (provider_type IN (
            'GOOGLE', 'GITHUB', 'MICROSOFT', 'DISCORD', 'GITLAB',
            'LINKEDIN', 'FACEBOOK', 'X',
            'OIDC', 'OAUTH2'
        ));
