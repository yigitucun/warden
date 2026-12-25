ALTER TABLE oauth2_clients
    ADD COLUMN ios_team_id VARCHAR(32),
    ADD COLUMN ios_bundle_id VARCHAR(255),
    ADD COLUMN android_package_name VARCHAR(255),
    ADD COLUMN android_sha256_fingerprints TEXT;
