# Warden Isolated 100k-User k6 Benchmark Suite

Reproducible, completely isolated benchmark suite for Warden's GraalVM Native Image (`warden:local-v1.0.1`).

## Isolation & Safety

- Uses dedicated `warden-bench-*` Docker Compose resources (`warden-bench-net`, `warden-bench-db`, `warden-bench`, `warden-bench-pgdata`).
- Host port bound to loopback only: `127.0.0.1:18099:8080`.
- Secrets are passed via environment variables at runtime (`BENCH_DB_PASSWORD`, `BENCH_MASTER_KEY`, `BENCH_ADMIN_PASSWORD`) and never committed to disk.

## Resource Limits & Bench Assumptions

- `warden-bench`: `cpus: "2.0"`, `mem_limit: 1g`, HikariCP pool default (`WARDEN_DB_POOL_MAX_SIZE=20`, plus 1 dedicated `LISTEN/NOTIFY` connection), Argon2id default (`Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()`, bulkhead concurrency = `max(1, availableProcessors())`).
- `warden-bench-db`: `postgres:18-alpine`, `cpus: "2.0"`, `mem_limit: 2g`.
- Rate limiting is disabled strictly inside the isolated bench container (`WARDEN_RATE_LIMIT_ENABLED=false`) and capacities raised to `1000000` so single-IP k6 traffic is not throttled by `429`.
- `realm_attack_protection` on the `bench` realm has `brute_force_enabled=FALSE`, `ip_throttle_enabled=FALSE`, `turnstile_enabled=FALSE`, and `hibp_mode='OFF'`.
- All 100,000 SQL-seeded users (`benchuser1`..`benchuser100000`) share the real Argon2id password hash copied from the `seed_template` user created through Warden's admin interface. Password verification still executes full Argon2id on every login.

## Seed Scale

- 1 dedicated realm: `bench`
- 100,000 users: `benchuser1`..`benchuser100000` (+ `seed_template`)
- 1,000 organizations: `org-1`..`org-1000`
- 50,000 organization memberships (50 members per org, uniformly distributed across users)

## Scenarios (`k6/warden-bench.js`)

Run one scenario at a time via `-e SCENARIO=<name>`:

1. `jwks_discovery`: Ramping arrival rate `100 -> 500 -> 1500 RPS` against JWKS and OIDC discovery.
2. `m2m_org_token`: Ramping arrival rate `10 -> 50 -> 150 -> 300 RPS` (`client_credentials` + `organization`, RSA sign + `V41` SHA-256 `*_hash` & `v1:` AES-GCM encrypted storage).
3. `token_introspect_userinfo`: Constant `100 RPS` alternating `/oauth2/introspect` (pre-minted M2M pool) and `/userinfo` (pre-minted user OIDC pool).
4. `org_member_search`: Constant `50 RPS` against `GET /admin/realms/bench/organizations/{publicId}/members/candidates?q=<prefix>` (V40 `text_pattern_ops` prefix search with `NOT EXISTS`).
5. `password_login_pkce`: Separate low-rate ramping `5 -> 15 -> 30 RPS` (authorize -> login GET/CSRF -> login POST with Argon2id -> authorize code -> PKCE token exchange).

## Running Manually

```bash
export BENCH_DB_PASSWORD=$(openssl rand -base64 24)
export BENCH_MASTER_KEY=$(openssl rand -base64 32)
export BENCH_ADMIN_PASSWORD=$(openssl rand -base64 18)

docker compose -f benchmarks/docker-compose.bench.yml up -d
# Create realm `bench`, template user `seed_template`, M2M client (allow_any_org_m2m=true), PKCE client.
docker exec -i warden-bench-db psql -U warden_bench -d warden_bench < benchmarks/seed-100k.sql

docker run --rm --network warden-bench-net \
  -v "$PWD/benchmarks:/benchmarks" \
  -e SCENARIO=jwks_discovery \
  grafana/k6:latest run --summary-export=/benchmarks/results/jwks_discovery.json /benchmarks/k6/warden-bench.js

docker compose -f benchmarks/docker-compose.bench.yml down -v
```
