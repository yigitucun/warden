-- B-Tree prefix indexes for realm-scoped case-insensitive member candidate search (100k+ users)
-- Uses text_pattern_ops without requiring superuser CREATE EXTENSION on managed PostgreSQL.
CREATE INDEX IF NOT EXISTS idx_users_realm_lower_username_prefix
    ON users (realm_id, LOWER(username) text_pattern_ops);

CREATE INDEX IF NOT EXISTS idx_users_realm_lower_email_prefix
    ON users (realm_id, LOWER(email) text_pattern_ops)
    WHERE email IS NOT NULL;
