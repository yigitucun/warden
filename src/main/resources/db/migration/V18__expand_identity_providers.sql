ALTER TABLE realm_identity_providers
    DROP CONSTRAINT IF EXISTS chk_realm_identity_providers_type;

ALTER TABLE realm_identity_providers
    ADD CONSTRAINT chk_realm_identity_providers_type
        CHECK (provider_type IN ('GOOGLE', 'GITHUB', 'MICROSOFT', 'DISCORD', 'GITLAB', 'OIDC', 'OAUTH2'));

ALTER TABLE realm_identity_providers
    ADD COLUMN IF NOT EXISTS preset_key TEXT,
    ADD COLUMN IF NOT EXISTS protocol TEXT,
    ADD COLUMN IF NOT EXISTS issuer_uri TEXT,
    ADD COLUMN IF NOT EXISTS authorization_uri TEXT,
    ADD COLUMN IF NOT EXISTS token_uri TEXT,
    ADD COLUMN IF NOT EXISTS user_info_uri TEXT,
    ADD COLUMN IF NOT EXISTS jwk_set_uri TEXT,
    ADD COLUMN IF NOT EXISTS user_id_attribute TEXT,
    ADD COLUMN IF NOT EXISTS email_attribute TEXT,
    ADD COLUMN IF NOT EXISTS name_attribute TEXT;

UPDATE realm_identity_providers
SET preset_key = COALESCE(preset_key, LOWER(provider_type)),
    protocol = COALESCE(protocol, CASE WHEN provider_type IN ('GOOGLE', 'MICROSOFT', 'GITLAB', 'OIDC') THEN 'OIDC' ELSE 'OAUTH2' END),
    issuer_uri = COALESCE(issuer_uri, CASE WHEN provider_type = 'GOOGLE' THEN 'https://accounts.google.com' ELSE NULL END),
    authorization_uri = COALESCE(authorization_uri, CASE
        WHEN provider_type = 'GOOGLE' THEN 'https://accounts.google.com/o/oauth2/v2/auth'
        WHEN provider_type = 'GITHUB' THEN 'https://github.com/login/oauth/authorize'
        ELSE NULL
    END),
    token_uri = COALESCE(token_uri, CASE
        WHEN provider_type = 'GOOGLE' THEN 'https://oauth2.googleapis.com/token'
        WHEN provider_type = 'GITHUB' THEN 'https://github.com/login/oauth/access_token'
        ELSE NULL
    END),
    user_info_uri = COALESCE(user_info_uri, CASE
        WHEN provider_type = 'GOOGLE' THEN 'https://openidconnect.googleapis.com/v1/userinfo'
        WHEN provider_type = 'GITHUB' THEN 'https://api.github.com/user'
        ELSE NULL
    END),
    jwk_set_uri = COALESCE(jwk_set_uri, CASE WHEN provider_type = 'GOOGLE' THEN 'https://www.googleapis.com/oauth2/v3/certs' ELSE NULL END),
    user_id_attribute = COALESCE(user_id_attribute, CASE WHEN provider_type = 'GITHUB' THEN 'id' ELSE 'sub' END),
    email_attribute = COALESCE(email_attribute, 'email'),
    name_attribute = COALESCE(name_attribute, 'name');

ALTER TABLE realm_identity_providers
    ALTER COLUMN preset_key SET NOT NULL,
    ALTER COLUMN protocol SET NOT NULL,
    ALTER COLUMN user_id_attribute SET NOT NULL,
    ALTER COLUMN email_attribute SET NOT NULL,
    ALTER COLUMN name_attribute SET NOT NULL;

ALTER TABLE realm_identity_providers
    ADD CONSTRAINT chk_realm_identity_providers_protocol
        CHECK (protocol IN ('OIDC', 'OAUTH2'));
