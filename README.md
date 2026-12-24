<img src="docs/banner.png" alt="Warden — Self-hosted OAuth2 and OpenID Connect server" width="100%">

# Warden

Self-hosted Identity and Access Management (IAM) server with multi-realm OAuth2 and OpenID Connect, shipped as a single GraalVM Native Image with PostgreSQL as its only external dependency.

[![CI](https://github.com/yigitucun/warden/actions/workflows/ci.yml/badge.svg)](https://github.com/yigitucun/warden/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/yigitucun/warden?display_name=tag)](https://github.com/yigitucun/warden/releases)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Java](https://img.shields.io/badge/Java-25-orange.svg)](https://openjdk.org/)
[![GraalVM](https://img.shields.io/badge/GraalVM-Native_Image-brightgreen.svg)](https://www.graalvm.org/)

## Screenshots

| Admin Console — Activity Overview | Identity Provider Catalog |
| --- | --- |
| ![Admin Console Overview](docs/screenshots/overview-dark.png) | ![Identity Provider Catalog](docs/screenshots/idp-catalog.png) |

| User Management & Detail Tabs | User Account Portal (Profile & MFA) |
| --- | --- |
| ![User Detail](docs/screenshots/users-detail.png) | ![Account Portal](docs/screenshots/account-portal.png) |

## Why Warden?

- **GraalVM Native Image:** Compiles to a standalone native binary container (`~182 MB` image) with fast cold starts (`~415 ms` startup) and a low memory footprint (`~109 MB` RSS) compared to traditional JVM IAM stacks.
- **PostgreSQL Only:** No Redis, no message broker, and no separate frontend deployment. Read-heavy configuration (realms, branding, forward auth, JWKS signing keys, OAuth2 clients, IdPs) is cached in-process with Caffeine and invalidated across nodes via PostgreSQL `LISTEN/NOTIFY` (`PgCacheInvalidationListener` holds 1 dedicated PostgreSQL connection outside the HikariCP pool when enabled, with short Caffeine TTLs as fallback); HTTP sessions are persisted in PostgreSQL via Spring Session JDBC. Flyway migration `V27` requires the PostgreSQL `pg_trgm` extension (`CREATE EXTENSION IF NOT EXISTS pg_trgm`) for trigram search indexes.
- **Server-Rendered UI:** Built with precompiled JTE templates, HTMX, Tailwind CSS 4, and Basecoat CSS — zero SPA bundle, strict `script-src 'self'` CSP, full offline asset delivery, and deterministic content-hashed asset versioning (`?v=<hash>` via `WardenAssets` without classpath scanning) served with `Cache-Control: public, max-age=31536000, immutable` (`VersionedStaticAssetCacheFilter`).

## Quickstart (Docker Compose)

No local Java or Node.js build is required — `compose.yaml` pulls the published image from GitHub Container Registry (`ghcr.io/yigitucun/warden:latest`).

1. Copy `.env.example` to `.env` and fill in `POSTGRES_PASSWORD`, `WARDEN_SECURITY_MASTER_KEY`, and `WARDEN_BOOTSTRAP_ADMIN_PASSWORD` (the bootstrap password must satisfy the realm password policy — at least 8 characters by default — otherwise startup exits cleanly with a policy violation; default bootstrap account is `admin` / `admin@warden.local`):

```bash
cp .env.example .env
# Generate a 32-byte Base64 master key for WARDEN_SECURITY_MASTER_KEY:
openssl rand -base64 32
```

2. Start PostgreSQL and Warden:

```bash
docker compose up -d
```

3. Open the Admin Console at `http://localhost:8080/admin` and sign in with your configured bootstrap admin credentials (`master` realm).

## Features

- **Multi-Realm OAuth2 & OpenID Connect:** Isolated realms with realm-specific issuers, Authorization Code + PKCE, Client Credentials, Device Authorization Flow (RFC 8628), OIDC Discovery, JWKS rotation/revocation, UserInfo, Token Revocation, Introspection, and refresh token rotation (Spring Authorization Server).
- **OAuth2 User Consent UI:** Branded per-realm authorization consent screen with scope details and connected application revocation in the User Account Portal.
- **Realm Branding & Live Preview:** Per-realm logo, colors, display customization, themed auth layout, and live preview in the Admin Console.
- **Forward Auth Outpost:** Multi-realm `/realms/{realm}/outpost/auth` endpoint for reverse proxies (Traefik, Nginx, Caddy) with per-realm Admin Console settings.
- **Outbound Webhooks:** HMAC-SHA256 signed event delivery backed by a PostgreSQL transactional outbox, SSRF target validation, delivery history, and Alert Dialog delete confirmation.
- **Admin REST API & OpenAPI / Swagger UI:** JWT-authenticated `/api/v1/**` management endpoints (realms, users, clients, roles, groups, IdPs, branding, forward auth, SMTP, sessions, audit logs, export/import, webhooks, and JWK signing keys) with optional OpenAPI 3 (`/v3/api-docs`) and Swagger UI (`/swagger-ui/index.html`).
- **Realm Export / Import & Startup Seeding:** JSON and YAML realm configuration export, import with merge/skip strategies, and automated startup seeding.
- **IP Rate Limiting:** Caffeine-backed, proxy-safe (`getRemoteAddr()`) per-node rate limiting for auth and OAuth2 token/introspect/revoke endpoints with `Retry-After`, CSP-safe `429` responses, and flood-protected `RATE_LIMIT_EXCEEDED` audit logging (`WARDEN_RATE_LIMIT_MAX_ENTRIES` applies per bucket, i.e. `2 * max-entries` total across `auth` and `token`; for multi-replica deployments, also enforce rate limits at your reverse proxy or ingress).
- **User Groups & Role Inheritance:** Flat, realm-isolated groups with effective role inheritance (direct + group-inherited union), Admin UI views showing direct vs. inherited role badges, and Basecoat `<dialog>` multi-select bulk assignment modals (searchable, paginated candidate lists, up to 50 IDs per request).
- **OIDC `groups` & `roles` Claims:** Emits sorted, deduplicated `roles` and `groups` claims in Access Tokens, ID Tokens, and `/userinfo` via the `groups` scope or per-client `includeGroupsClaim` toggle.
- **Passkeys / WebAuthn Authentication:** Passwordless WebAuthn/Passkey registration and sign-in (`webauthn4j-core`, per-realm enablement, Account Portal & Admin Console management, UV-aware MFA satisfaction, post-assertion email verification enforcement, rate limiting, and strict-CSP client JS).
- **Custom Error Handling & Strict CSP:** Branded HTML/JSON error pages (`400`–`5xx`) without stack-trace leaks, role-aware default redirects (`/` → `/admin` for `master` admins, `/realms/{realm}/account` for standard users), Account Portal fallback on `403` responses, and strict `script-src 'self'` CSP compliance.
- **Social Login & External IdPs:** Built-in presets for **Google**, **GitHub**, **Microsoft**, **Discord**, **GitLab**, **LinkedIn**, **Facebook**, and **X (Twitter)** with **PKCE (`S256`)**, plus unlimited **Generic OIDC** and **Generic OAuth2** providers, encrypted client secrets, CSRF `state` / OIDC `nonce` checks, and automatic user provisioning.
- **RBAC:** Realm-scoped roles, user role assignments, and JWT role claims.
- **TOTP MFA & Recovery Codes:** RFC 6238 authenticator enrollment with local inline SVG QR codes, 3+3 Input OTP challenge with recovery code toggle, replay protection, single-use hashed recovery codes, and optional realm-wide MFA enforcement.
- **Admin Console & Activity Dashboard:** Server-side paginated Data Tables (`Users`, `Groups`, `Roles`, `Clients`, `Audit Logs`, `Sessions`), tabbed user and group management with Basecoat `<dialog>` bulk assignment modals, strict-CSP Basecoat toast notifications and loading spinners, and `7d` / `30d` / `90d` Activity charts (Daily Active Users, Successful Logins, Signups, Failed Logins).
- **Self-Service & Account Portal:** User profile editing, password changes with CSP-safe visibility toggle, Passkeys & MFA management, active session revocation, active realm preservation when returning to Admin Console, self-registration with enabled social/OIDC IdP buttons, post-authentication email verification feedback, and anti-enumeration password reset.
- **Transactional Email & Per-Realm SMTP:** Encrypted per-realm SMTP settings with StartTLS/SSL support and minimalist HTML + plain-text (`multipart/alternative`) email templates.
- **Dark / Light Theme & i18n:** System-aware Dark / Light mode and full **English (`en`)** + **Turkish (`tr`)** localization.
- **Security & Performance:** Argon2 password hashing, AES-256-GCM encryption at rest, brute-force lockout, password policies, open-redirect hardening (`SafeRedirectValidator`), human-readable security audit logging, and built-in Caffeine in-memory caching.

## Key Endpoints

| Endpoint | Purpose |
| --- | --- |
| `/admin` | Admin Console (requires `ADMIN` role in `master` realm) |
| `/realms/{realm}/login` | Realm login page (local, passkeys, and enabled social/OIDC IdPs) |
| `/realms/{realm}/account` | User Account Portal (profile, passkeys, MFA, theme, language, sessions) |
| `/realms/{realm}/.well-known/openid-configuration` | Realm-specific OIDC Discovery document |
| `/realms/{realm}/.well-known/jwks.json` | Realm-specific JSON Web Key Set (JWKS) |
| `/api/v1/realms/{realm}/webhooks` | Admin REST API for realm webhooks, secret rotation, test pings, and delivery history/retry |
| `/api/v1/realms/{realm}/keys` | Admin REST API for realm signing key metadata, rotation, and revocation |
| `/actuator/health` | Liveness and readiness health probes |

## Environment Variables

All runtime settings are configured via environment variables (see [.env.example](.env.example)):

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `POSTGRES_DB` | No | `warden` | PostgreSQL database name (`compose.yaml`). |
| `POSTGRES_USER` | No | `warden` | PostgreSQL username (`compose.yaml`). |
| `POSTGRES_PASSWORD` | Yes (Compose) | — | PostgreSQL password wired to `WARDEN_DB_PASSWORD`. |
| `WARDEN_DB_URL` | Yes | `jdbc:postgresql://localhost:5432/warden` | PostgreSQL JDBC URL. |
| `WARDEN_DB_USERNAME` | Yes | `warden` | Database username. |
| `WARDEN_DB_PASSWORD` | Yes | — | Database password. |
| `WARDEN_DB_POOL_MAX_SIZE` | No | `20` | HikariCP maximum pool size. Note: `PgCacheInvalidationListener` holds **+1** dedicated `DriverManager` connection outside this pool when `WARDEN_CACHE_PG_NOTIFY_ENABLED=true`. |
| `WARDEN_DB_POOL_MIN_IDLE` | No | `2` | HikariCP minimum idle connections. |
| `WARDEN_DB_POOL_CONNECTION_TIMEOUT_MS` | No | `5000` | HikariCP connection checkout timeout in milliseconds. |
| `WARDEN_DB_POOL_MAX_LIFETIME_MS` | No | `1800000` | HikariCP maximum connection lifetime in milliseconds (30 minutes). |
| `WARDEN_DB_POOL_LEAK_DETECTION_MS` | No | `0` | HikariCP connection leak detection threshold in milliseconds (`0` disables). |
| `WARDEN_SECURITY_MASTER_KEY` | Yes* | — | 32-byte Base64 AES-256-GCM key for JWKS private keys, TOTP secrets, SMTP passwords, and IdP client secrets (*or use `WARDEN_SECURITY_MASTER_KEY_FILE`, not both). |
| `WARDEN_SECURITY_MASTER_KEY_FILE` | No | — | Path to a secret file containing the 32-byte Base64 master key (ideal for Docker/Kubernetes secrets). Mutually exclusive with `WARDEN_SECURITY_MASTER_KEY`. |
| `WARDEN_ARGON2_MAX_CONCURRENCY` | No | Available CPU cores | Maximum concurrent Argon2 hash/verify operations permitted by the semaphore bulkhead before returning `503 Service Unavailable` with `Retry-After`. |
| `WARDEN_ARGON2_ACQUIRE_TIMEOUT_MS` | No | `2000` | Maximum time in milliseconds to wait for an Argon2 concurrency permit before rejecting with `503`. |
| `WARDEN_RATE_LIMIT_MAX_ENTRIES` | No | `100000` | Max tracked IP entries **per bucket** (`auth` and `token` separately, so total budget is `2 * max-entries` per node). In multi-replica deployments, also apply rate limiting at the reverse proxy/ingress layer. |
| `WARDEN_BOOTSTRAP_ADMIN_USERNAME` | No | `admin` | Initial `master` realm administrator username (email defaults to `<username>@warden.local`, i.e. `admin@warden.local`). |
| `WARDEN_BOOTSTRAP_ADMIN_PASSWORD` | Recommended | — | Initial `master` realm administrator password (only runs when no admin exists). Must satisfy the realm password policy (at least 8 characters by default) or startup exits cleanly with a policy violation. |
| `WARDEN_PORT` | No | `8080` | HTTP listen port. |
| `WARDEN_PUBLIC_URL` | Recommended | `http://localhost:8080` | Canonical public base URL (`http://` or `https://`, trailing slash normalized) used for all outbound email links (password reset, email verification) and default WebAuthn/Passkey RP ID & origin so links and passkeys never trust request `Host`/`X-Forwarded-Host` headers. |
| `WARDEN_WEBAUTHN_RP_ID` | No | Derived from `WARDEN_PUBLIC_URL` | Optional WebAuthn Relying Party ID override (must equal the allowed origin host or a valid registrable domain suffix, e.g. `example.com`). |
| `WARDEN_WEBAUTHN_ALLOWED_ORIGINS` | No | Derived from `WARDEN_PUBLIC_URL` | Optional comma-separated list of exact WebAuthn allowed origins (`scheme://host[:port]`, no path). |
| `SERVER_FORWARD_HEADERS_STRATEGY` | No | `none` | Forwarded-header handling (`none`, `framework`, `native`). Set to `framework` **only** behind a trusted reverse proxy that strips/overwrites client `X-Forwarded-*` headers. |
| `WARDEN_HEALTH_SHOW_DETAILS` | No | `never` | `/actuator/health` detail visibility (`never`, `when-authorized`, `always`). |
| `WARDEN_METRICS_PROMETHEUS_ACCESS` | No | `none` | Controls `/actuator/prometheus` (`none` to disable, `read-only` to enable). **Warning:** `read-only` exposes `/actuator/prometheus` unauthenticated on the main HTTP port — block it from external access at your reverse proxy. |
| `WARDEN_LOG_FORMAT` | No | — | Structured console logging format (`ecs`, `logstash`, or `gelf`; leave empty for default human-readable logs). |
| `WARDEN_SHUTDOWN_TIMEOUT` | No | `30s` | Graceful shutdown drain timeout for active requests and background workers. |
| `WARDEN_RETENTION_ENABLED` | No | `true` | Enables multi-node-safe automatic PostgreSQL retention cleanup (uses `pg_try_advisory_xact_lock`). |
| `WARDEN_RETENTION_INTERVAL` | No | `6h` | Interval between automatic retention cleanup sweeps (`WARDEN_RETENTION_INITIAL_DELAY` defaults to `5m`). |
| `WARDEN_RETENTION_BATCH_SIZE` | No | `1000` | Maximum number of rows deleted per batch transaction during retention cleanup. |
| `WARDEN_RETENTION_MAX_RUN_DURATION` | No | `30s` | Maximum wall-clock time budget per retention sweep before yielding until the next scheduled run. |
| `WARDEN_RETENTION_AUDIT_LOG_MAX_AGE` | No | `90d` | Retention window for `audit_logs` (set to `0s` to disable). |
| `WARDEN_RETENTION_WEBHOOK_DELIVERY_MAX_AGE` | No | `30d` | Retention window for terminal (`SUCCEEDED`/`DEAD`) `webhook_deliveries` (`0s` disables; `WARDEN_RETENTION_WEBHOOK_DELIVERY_STALE_PENDING_MAX_AGE` also defaults to `30d`). |
| `WARDEN_RETENTION_OAUTH2_AUTHORIZATION_GRACE_PERIOD` | No | `7d` | Grace period after expiration before purging `oauth2_authorizations` (`0s` disables). |
| `WARDEN_RETENTION_ACTION_TOKEN_GRACE_PERIOD` | No | `7d` | Grace period after expiration/use before purging `user_action_tokens` (`0s` disables). |
| `WARDEN_RETENTION_USER_SESSION_MAX_AGE` | No | `30d` | Retention window for revoked or inactive `user_sessions` (`0s` disables; `WARDEN_RETENTION_SPRING_SESSION_ENABLED` defaults to `true`). |
| `WARDEN_OPENAPI_ENABLED` | No | `false` | Enables OpenAPI 3 specification at `/v3/api-docs` (scoped to `/api/v1/**`). |
| `WARDEN_SWAGGER_UI_ENABLED` | No | `false` | Enables Swagger UI at `/swagger-ui/index.html` (requires `WARDEN_OPENAPI_ENABLED=true`). |
| `WARDEN_CACHE_PG_NOTIFY_ENABLED` | No | `true` | Enables multi-node Caffeine cache invalidation via PostgreSQL `LISTEN/NOTIFY` (`warden.cache.pg-notify.enabled`). Holds 1 dedicated PostgreSQL connection outside HikariCP; set to `false` for PgBouncer transaction pooling (short Caffeine TTLs serve as fallback). |
| `WARDEN_WEBHOOKS_ENABLED` | No | `true` | Enables outbound HMAC-SHA256 signed webhooks and the PostgreSQL outbox delivery worker (`warden.webhooks.enabled`). |
| `WARDEN_WEBHOOKS_ALLOW_INSECURE_TARGETS` | No | `false` | Allows `http://` and loopback (`127.0.0.0/8`, `::1`) webhook target URLs for local dev/testing only. Never enable in production. |
| `WARDEN_IMAGE` | No | `ghcr.io/yigitucun/warden:latest` | Container image override in `compose.yaml`. |

## Reverse Proxy

Warden defaults to `server.forward-headers-strategy: none` (changed from `framework` in **v0.4.1**) so direct deployments cannot be spoofed via client-supplied `X-Forwarded-For` or `X-Forwarded-Host` headers.

> **Upgrading from v0.4.0 or earlier behind a reverse proxy?** Set `SERVER_FORWARD_HEADERS_STRATEGY=framework` and `WARDEN_PUBLIC_URL=https://auth.example.com` in your `.env`, and ensure your proxy (**Traefik**, **Nginx**, or **Caddy**) **overwrites** (never blindly appends/trusts) client `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-For` headers so OIDC `issuer` values, Discovery metadata, and OAuth2 redirect URIs resolve with `https://`.

For **Forward Auth** (`/realms/{realm}/outpost/auth`) across sibling subdomains (e.g. Warden at `auth.example.com` protecting `grafana.example.com`), configure Spring Boot's session cookie domain so browsers send the `SESSION` cookie to both Warden and protected hosts:

- `SERVER_SERVLET_SESSION_COOKIE_DOMAIN=.example.com`
- `SERVER_SERVLET_SESSION_COOKIE_SECURE=true` (recommended for HTTPS)
- `SERVER_SERVLET_SESSION_COOKIE_SAME_SITE=lax` (default; allows top-level post-login redirects)

## Local Development

Prerequisites: Java 25, Node.js 22+, and Docker (for PostgreSQL and Testcontainers).

```bash
# 1. Build frontend assets (minified CSS + closed IIFE metrics bundle)
npm ci
npm run build

# 2. Start local PostgreSQL (compose.dev.yaml)
docker compose -f compose.dev.yaml up -d

# 3. Run the full test suite (Testcontainers PostgreSQL + Spring AOT)
./gradlew test --console=plain

# 4. Run locally with dev profile (hot-reloaded JTE templates, seeded admin/admin123)
# Optionally set a persistent 32-byte Base64 WARDEN_SECURITY_MASTER_KEY via env var or .env.local
# (otherwise the dev profile generates an ephemeral in-memory key on each restart):
echo "WARDEN_SECURITY_MASTER_KEY=$(openssl rand -base64 32)" > .env.local
./gradlew bootRun --args='--spring.profiles.active=dev'

# 5. Build a local GraalVM Native Image container
# (WardenRuntimeHints registers precompiled JTE templates, WebAuthn, session serialization, and Caffeine cache hints)
./gradlew bootBuildImage --imageName=warden:local
```

## Roadmap

- Fine-Grained Authorization (Resources, Permissions, and Policies)
- LDAP / Active Directory Federation
- Interactive `/setup` onboarding UI

## Security

See [SECURITY.md](SECURITY.md) for private vulnerability reporting and production hardening guidance.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Yiğit Ali Uçun.
