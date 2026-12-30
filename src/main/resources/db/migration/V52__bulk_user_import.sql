-- Warden v1.4.0 Slice 3: Hash-Preserving Bulk User Import & Lazy Argon2id Upgrade.
-- Passwords live in credentials.secret_hash (V4) and history in user_password_history.password_hash (V45).
-- Ensure both columns are unbounded TEXT so long PHC Argon2id and PBKDF2-SHA512 hashes never truncate.
-- Bulk import is synchronous and strictly bounded (<= 1,000 users, <= 5 MB), so no job queue table is required.

ALTER TABLE credentials
    ALTER COLUMN secret_hash TYPE TEXT;

ALTER TABLE user_password_history
    ALTER COLUMN password_hash TYPE TEXT;
