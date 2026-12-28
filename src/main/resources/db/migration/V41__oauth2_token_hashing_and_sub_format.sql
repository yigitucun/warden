ALTER TABLE oauth2_authorizations
    ADD COLUMN state_hash VARCHAR(64),
    ADD COLUMN authorization_code_hash VARCHAR(64),
    ADD COLUMN access_token_hash VARCHAR(64),
    ADD COLUMN oidc_id_token_hash VARCHAR(64),
    ADD COLUMN refresh_token_hash VARCHAR(64),
    ADD COLUMN user_code_hash VARCHAR(64),
    ADD COLUMN device_code_hash VARCHAR(64);

UPDATE oauth2_authorizations
SET state_hash = CASE WHEN state IS NOT NULL THEN encode(sha256(convert_to(state, 'UTF8')), 'hex') END,
    authorization_code_hash = CASE WHEN authorization_code_value IS NOT NULL THEN encode(sha256(convert_to(authorization_code_value, 'UTF8')), 'hex') END,
    access_token_hash = CASE WHEN access_token_value IS NOT NULL THEN encode(sha256(convert_to(access_token_value, 'UTF8')), 'hex') END,
    oidc_id_token_hash = CASE WHEN oidc_id_token_value IS NOT NULL THEN encode(sha256(convert_to(oidc_id_token_value, 'UTF8')), 'hex') END,
    refresh_token_hash = CASE WHEN refresh_token_value IS NOT NULL THEN encode(sha256(convert_to(refresh_token_value, 'UTF8')), 'hex') END,
    user_code_hash = CASE WHEN user_code_value IS NOT NULL THEN encode(sha256(convert_to(user_code_value, 'UTF8')), 'hex') END,
    device_code_hash = CASE WHEN device_code_value IS NOT NULL THEN encode(sha256(convert_to(device_code_value, 'UTF8')), 'hex') END;

DROP INDEX IF EXISTS idx_oauth2_authorizations_realm_state;
DROP INDEX IF EXISTS idx_oauth2_authorizations_realm_auth_code;
DROP INDEX IF EXISTS idx_oauth2_authorizations_realm_access_token;
DROP INDEX IF EXISTS idx_oauth2_authorizations_realm_refresh_token;
DROP INDEX IF EXISTS idx_oauth2_authorizations_realm_id_token;
DROP INDEX IF EXISTS idx_oauth2_authorizations_realm_user_code;
DROP INDEX IF EXISTS idx_oauth2_authorizations_realm_device_code;

CREATE INDEX idx_oauth2_authorizations_realm_state_hash
    ON oauth2_authorizations (realm_id, state_hash)
    WHERE state_hash IS NOT NULL;
CREATE INDEX idx_oauth2_authorizations_realm_auth_code_hash
    ON oauth2_authorizations (realm_id, authorization_code_hash)
    WHERE authorization_code_hash IS NOT NULL;
CREATE INDEX idx_oauth2_authorizations_realm_access_token_hash
    ON oauth2_authorizations (realm_id, access_token_hash)
    WHERE access_token_hash IS NOT NULL;
CREATE INDEX idx_oauth2_authorizations_realm_refresh_token_hash
    ON oauth2_authorizations (realm_id, refresh_token_hash)
    WHERE refresh_token_hash IS NOT NULL;
CREATE INDEX idx_oauth2_authorizations_realm_id_token_hash
    ON oauth2_authorizations (realm_id, oidc_id_token_hash)
    WHERE oidc_id_token_hash IS NOT NULL;
CREATE INDEX idx_oauth2_authorizations_realm_user_code_hash
    ON oauth2_authorizations (realm_id, user_code_hash)
    WHERE user_code_hash IS NOT NULL;
CREATE INDEX idx_oauth2_authorizations_realm_device_code_hash
    ON oauth2_authorizations (realm_id, device_code_hash)
    WHERE device_code_hash IS NOT NULL;

ALTER TABLE realms
    ADD COLUMN sub_format VARCHAR(16) NOT NULL DEFAULT 'USERNAME',
    ADD CONSTRAINT chk_realms_sub_format CHECK (sub_format IN ('UUID', 'USERNAME'));
