-- Custom User Metadata (JSONB) & Declarative Claim Templates (per OAuth2 client)

ALTER TABLE users
    ADD COLUMN public_metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN private_metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD CONSTRAINT chk_users_public_metadata_object CHECK (jsonb_typeof(public_metadata) = 'object'),
    ADD CONSTRAINT chk_users_private_metadata_object CHECK (jsonb_typeof(private_metadata) = 'object');

ALTER TABLE oauth2_clients
    ADD COLUMN claim_templates JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD CONSTRAINT chk_oauth2_clients_claim_templates_array CHECK (jsonb_typeof(claim_templates) = 'array');
