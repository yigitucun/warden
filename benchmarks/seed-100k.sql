-- Idempotent 100k-user / 1k-org / 50k-membership seed script for the isolated `bench` realm.
-- Requires:
--   1. Realm `bench` already created.
--   2. Template user `seed_template` already created in `bench` with a real Argon2id PASSWORD credential.
-- All benchmark users share `seed_template`'s Argon2id hash so password verification stays real
-- without spending hours hashing 100,000 passwords during setup.

BEGIN;

DO $$
DECLARE
    v_realm_id UUID;
    v_template_hash TEXT;
BEGIN
    SELECT id INTO v_realm_id
    FROM realms
    WHERE name = 'bench';

    IF v_realm_id IS NULL THEN
        RAISE EXCEPTION 'Realm "bench" not found. Create it before running seed-100k.sql.';
    END IF;

    SELECT c.secret_hash INTO v_template_hash
    FROM credentials c
    INNER JOIN users u ON u.id = c.user_id AND u.realm_id = c.realm_id
    WHERE u.realm_id = v_realm_id
      AND u.username = 'seed_template'
      AND c.type = 'PASSWORD';

    IF v_template_hash IS NULL THEN
        RAISE EXCEPTION 'Template user "seed_template" with PASSWORD credential not found in realm "bench".';
    END IF;

    -- Disable attack protection / bot detection strictly for the isolated bench realm.
    INSERT INTO realm_attack_protection (
        realm_id,
        brute_force_enabled,
        ip_throttle_enabled,
        hibp_mode,
        turnstile_enabled,
        updated_at
    )
    VALUES (v_realm_id, FALSE, FALSE, 'OFF', FALSE, now())
    ON CONFLICT (realm_id) DO UPDATE
    SET brute_force_enabled = FALSE,
        ip_throttle_enabled = FALSE,
        hibp_mode = 'OFF',
        turnstile_enabled = FALSE,
        updated_at = now();

    -- 1. Seed 100,000 users (benchuser1..benchuser100000)
    INSERT INTO users (
        id,
        realm_id,
        username,
        email,
        first_name,
        last_name,
        enabled,
        email_verified,
        email_mfa_enabled,
        failed_login_attempts,
        locked_until,
        last_failed_login_at,
        created_at,
        updated_at
    )
    SELECT
        gen_random_uuid(),
        v_realm_id,
        'benchuser' || g,
        'benchuser' || g || '@bench.local',
        'Bench',
        'User ' || g,
        TRUE,
        TRUE,
        FALSE,
        0,
        NULL,
        NULL,
        now(),
        now()
    FROM generate_series(1, 100000) AS g
    ON CONFLICT (realm_id, username) DO NOTHING;

    -- 2. Seed matching PASSWORD credentials sharing the real Argon2id hash
    INSERT INTO credentials (
        id,
        realm_id,
        user_id,
        type,
        secret_hash,
        created_at,
        updated_at
    )
    SELECT
        gen_random_uuid(),
        v_realm_id,
        u.id,
        'PASSWORD',
        v_template_hash,
        now(),
        now()
    FROM users u
    WHERE u.realm_id = v_realm_id
      AND u.username LIKE 'benchuser%'
    ON CONFLICT (realm_id, user_id, type) DO NOTHING;

    -- 3. Seed 1,000 organizations (org-1..org-1000; public_id matches ^org_[0-9A-Za-z]{16}$)
    INSERT INTO organizations (
        id,
        public_id,
        realm_id,
        name,
        display_name,
        third_party_access_policy,
        per_app_access_enabled,
        created_at,
        updated_at
    )
    SELECT
        gen_random_uuid(),
        'org_' || LPAD(g::TEXT, 16, '0'),
        v_realm_id,
        'org-' || g,
        'Bench Organization ' || g,
        'BLOCK',
        FALSE,
        now(),
        now()
    FROM generate_series(1, 1000) AS g
    ON CONFLICT (realm_id, name) DO NOTHING;

    -- 4. Seed 50,000 memberships (50 members per org, uniformly spread across benchuser1..benchuser100000)
    -- Mapping: (o = 1..1000, m = 1..50) -> user_num = (m - 1) * 2000 + o (range 1..99000, unique per pair)
    INSERT INTO organization_members (
        realm_id,
        organization_id,
        user_id,
        created_at
    )
    SELECT
        v_realm_id,
        o.id,
        u.id,
        now()
    FROM generate_series(1, 1000) AS org_num
    CROSS JOIN generate_series(1, 50) AS member_slot
    INNER JOIN organizations o
        ON o.realm_id = v_realm_id
       AND o.name = 'org-' || org_num
    INNER JOIN users u
        ON u.realm_id = v_realm_id
       AND u.username = 'benchuser' || ((member_slot - 1) * 2000 + org_num)
    ON CONFLICT (organization_id, user_id) DO NOTHING;
END $$;

COMMIT;

ANALYZE realms;
ANALYZE users;
ANALYZE credentials;
ANALYZE organizations;
ANALYZE organization_members;
ANALYZE realm_attack_protection;
