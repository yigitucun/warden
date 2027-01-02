<img src="docs/screenshots/banner.jpeg" alt="Warden — Self-hosted OAuth2 and OpenID Connect server" width="100%">

# Warden

Self-hosted Identity and Access Management (IAM) server with multi-realm OAuth2 and OpenID Connect, shipped as a single GraalVM Native Image with PostgreSQL as its only external dependency.

[![CI](https://github.com/yigitucun/warden/actions/workflows/ci.yml/badge.svg)](https://github.com/yigitucun/warden/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/yigitucun/warden?display_name=tag)](https://github.com/yigitucun/warden/releases)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Java](https://img.shields.io/badge/Java-25-orange.svg)](https://openjdk.org/)
[![GraalVM](https://img.shields.io/badge/GraalVM-Native_Image-brightgreen.svg)](https://www.graalvm.org/)

## Screenshots

<table>
  <tr>
    <td width="50%">
      <strong>Admin Console — Overview</strong><br>
      <img src="docs/screenshots/admin-overview.png" alt="Admin Console Overview showing Acme Cloud KPIs, 30-day Daily Active Users curve, and updated v1.0+ sidebar navigation" width="100%">
    </td>
    <td width="50%">
      <strong>B2B Organizations</strong><br>
      <img src="docs/screenshots/organizations.png" alt="B2B Organizations list showing Acme Corp, Helios Systems, Kestrel Bio, Meridian Health, and Northwind Labs with members, roles, and verified domains" width="100%">
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>Branded Organization Login</strong><br>
      <img src="docs/screenshots/org-login.png" alt="Branded Organization Login page for Acme Corp with custom indigo accent, passkey and social SSO buttons, and signup hidden in org context" width="100%">
    </td>
    <td width="50%">
      <strong>Security Center</strong><br>
      <img src="docs/screenshots/security-center.png" alt="Security Center dashboard with 30-day threat behavior trends, applications, connections, blocked IPs, and alert history" width="100%">
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>Identity Provider Catalog</strong><br>
      <img src="docs/screenshots/identity-providers.png" alt="Identity Provider Catalog grid showing configured Google, GitHub, and Microsoft providers plus Discord, GitLab, LinkedIn, Facebook, X, Generic OIDC, and Generic OAuth2" width="100%">
    </td>
    <td width="50%">
      <strong>User Account Portal (Profile &amp; MFA)</strong><br>
      <img src="docs/screenshots/account-portal.png" alt="User Account Portal for Elena Vance showing profile details, verified email badge, MFA setup banner, theme preferences, and clean Admin Console header" width="100%">
    </td>
  </tr>
</table>

## Why Warden?

- **GraalVM Native Image:** Standalone multi-arch (`linux/amd64` & `linux/arm64`) Distroless GraalVM 25 Native Image container with ~`1.3s` cold starts and ~`135 MiB` idle RSS (`postgres:18-alpine` as the only external service).
- **PostgreSQL Only:** No Redis, no message broker, and no separate frontend deployment. Read-heavy configuration is cached in-process with Caffeine and invalidated across nodes via PostgreSQL `LISTEN/NOTIFY`; HTTP sessions are persisted in PostgreSQL via Spring Session JDBC; `private_key_jwt` `jti` replay protection is enforced atomically in PostgreSQL (`V55`). Flyway migrations cover **`V1`–`V58`** (`V27` requires the PostgreSQL **`pg_trgm`** extension; on managed PostgreSQL such as AWS RDS, Cloud SQL, Azure Flexible Server, Neon, or Supabase, pre-install `CREATE EXTENSION IF NOT EXISTS pg_trgm;` if the application DB user is not a superuser).
- **Server-Rendered UI:** Precompiled JTE templates, HTMX, Tailwind CSS `4.3.5`, and Basecoat CSS `1.5.2` (`nova`) — zero SPA bundle, strict `script-src 'self'` CSP, zero inline `<script>` tags or `on*=` handlers, content-hashed offline assets (`?v=<hash>`), and full **English (`en`) / Turkish (`tr`)** localization with Dark/Light mode.

## Getting Started (Docker Compose)

No local Java or Node.js build is required — `compose.yaml` pulls the published image from GitHub Container Registry (`ghcr.io/yigitucun/warden:latest`).

1. Copy `.env.example` to `.env` and fill in `POSTGRES_PASSWORD`, `WARDEN_SECURITY_MASTER_KEY`, and `WARDEN_BOOTSTRAP_ADMIN_PASSWORD` (at least 8 characters by default; bootstrap account is `admin` / `admin@warden.local`):

```bash
cp .env.example .env
# Generate a 32-byte Base64 master key for WARDEN_SECURITY_MASTER_KEY:
openssl rand -base64 32
```

2. Start PostgreSQL and Warden:

```bash
docker compose up -d
```

3. Open the Admin Console at `http://localhost:8080/admin` and sign in with your bootstrap admin credentials (`master` realm).

> **Note:** When using an external or managed PostgreSQL database (AWS RDS, Cloud SQL, Azure Flexible Server, Neon, Supabase, etc.) where the application user is not a superuser, pre-install the **`pg_trgm`** extension required by migration `V27` (`CREATE EXTENSION IF NOT EXISTS pg_trgm;`).

## Core Features

See [CHANGELOG.md](CHANGELOG.md) for the full release history (`v0.8.1` → `v1.7.4`).

- **Universal Login & Branding Studio (`V58`):** Redesigned Branding Hub, full-screen 3-panel Visual Theme Studio, Text & Translations Studio, 10 self-hosted OFL fonts, `--wb-*` theme CSS engine (`/realms/{realm}/branding/theme.css`), Branding REST API, and `RealmConfigDocument` export/import support.

- **Multi-Realm OAuth2 & OpenID Connect:** Isolated realms with realm-specific issuers, Authorization Code + PKCE, Client Credentials, **Device Authorization Flow — RFC 8628 (`V51`)** with public/confidential clients, explicit anti-phishing approval, and multi-node `slow_down` backoff, OIDC Discovery (including RFC 8176 **`amr`** ID Token claims), UserInfo (`GET` + `POST` body token), Revocation, Introspection, **OIDC Back-Channel Logout 1.0 (`V46`)** with opaque `oidc_sid` / `logout+jwt` / `FOR UPDATE SKIP LOCKED` outbox, **`RS256` / `ES256` / `EdDSA` (`Ed25519`)** JWKS signing key rotation, **Refresh Token Reuse Detection** with authorization-family revocation (`V42`), SHA-256 hash-indexed + AES-256-GCM encrypted token storage (`V41`), configurable `sub_format` (`UUID` | `USERNAME`), and branded User Consent UI. Verified locally against the OpenID Foundation Conformance Suite (`release-v5.3.6`: `oidcc-config`, `oidcc-backchannel-rp-initiated-logout`, `oidcc-basic`, and `oidcc-rp-initiated-logout` — not a paid official certification).
- **Account Linking & Hash-Preserving Bulk Migration (`V50`, `V52`):** Realm-scoped federated **Account Linking** (`MANUAL_ONLY` / `VERIFIED_EMAIL_AUTO`) with self-service link/unlink and last-auth-method anti-lockout protection, plus **JSON/CSV Bulk User Import** (max 1,000 users / 5 MB, `dryRun`, `SKIP`/`FAIL`/`UPSERT`) preserving `Argon2id`, `BCrypt` (`$2a$`/`$2b$`/`$2y$`), and `PBKDF2-SHA256`/`512` hashes with transparent non-transactional lazy upgrade to Warden Argon2id on first sign-in.
- **Custom User Metadata & Declarative Claim Templates (`V47`):** Realm-scoped `public_metadata` and `private_metadata` (`JSONB`, 16 KB / 5-level guard) plus zero-script per-client claim mapping rules with 20 reserved JWT claims protected.
- **Fine-Grained RBAC & Delegated Realm Admin (`V48`–`V49`):** Realm permissions (`Role → Permission`) with direct + group-inherited resolution and conditional Access Token `"permissions"` emission, plus `REALM_ADMIN` / `REALM_VIEWER` delegated admin scoping with immediate revocation, read-only / export / `private_metadata` guards, and `ADMINS_ONLY` MFA enforcement.
- **SCIM 2.0 Provisioning (`V56`):** Standards-compliant RFC 7643/7644 `/realms/{realm}/scim/v2` Discovery, `/Users`, and `/Groups` endpoints with SHA-256 hashed `wscim_` bearer tokens (realm-wide or organization-scoped with zero cross-org enumeration and multi-org safe delete semantics), tested Okta & Microsoft Entra ID `PATCH` dialect compatibility, immediate deprovisioning kill-switch (user disable/delete, session & OAuth2 token revocation, trusted-device revocation, OIDC Back-Channel Logout, and audit/webhook dispatch), plus Admin Console UI and Admin REST API token management.
- **B2B Organizations (`V39`–`V40`):** Per-organization branding with live preview, metadata, members (`LIMIT 25` + `text_pattern_ops` prefix search), linked groups, org-scoped roles, invitations, connections, app policies, pure-Java RFC 1035 DNS TXT domain verification with Organization Discovery, explicit/Any-Org M2M access, and `org_id`/`org_name`/`org_roles` JWT claims.
- **Access Control & Signup Abuse Protection (`V43`):** Per-realm `access_mode` (`OPEN`, `INVITE_ONLY`, `WAITLIST`), public waitlist submission with Admin approval/rejection, Email & Domain Allowlist/Blocklist rules, offline disposable email domain blocking, and optional `+tag` email alias blocking.
- **Authentication, Passkeys & Passwordless (`V44`):** Local password login (Argon2id + concurrency bulkhead), **Passkeys / WebAuthn** primary login, **Passwordless Email OTP & Magic Link** login (link-scanner-safe `GET` confirm + `POST` consume), configurable email verification modes (`link` / `code` / both), and social/enterprise SSO presets (Google, GitHub, Microsoft, Discord, GitLab, LinkedIn, Facebook, X, Generic OIDC/OAuth2).
- **MFA, Trusted Devices & Password History (`V45`):** Authenticator App (`TOTP`) with hashed recovery codes (self-service regeneration and `.txt` download), Email OTP MFA, **WebAuthn / Security Keys as 2FA** (reusing enrolled passkeys), **Conditional MFA** (`NEVER`, `ADMINS_ONLY`, `ALWAYS`) with inline dependency validation, realm-scoped **Trusted Devices** (`HttpOnly; SameSite=Lax`, SHA-256 hashed, auto-revoked on password change/reset or revoke-all), and configurable **Password History** (`0`–`12`, enforced outside DB transactions).
- **Client Platform & API Access (`V32`–`V34`, `V37`):** Auth0-style client creation & tabbed detail (`Settings`, `URLs`, `Credentials`, `API Access`, `Connections`), overlapping secret rotation, `private_key_jwt` (RFC 7523), mTLS (`cnf.x5t#S256`), RFC 8707 Resource Servers & scopes, per-client connection policies, and stateless `.well-known` Apple/Android App Links.
- **Attack Protection & Security Center (`V28`–`V30`, `V35`):** Multi-provider Bot Detection (`Cloudflare Turnstile`, self-hosted `ALTCHA`, `Google reCAPTCHA v2`, `hCaptcha`), Suspicious IP Throttling, Brute-Force lockout, HIBP k-anonymity Breached Password checks, IP rate limiting (`auth`, `token`, `admin_api`), blocked IP management, alert history, and server-rendered SVG charts.
- **Operations, Email & Admin Console:** Command palette (`⌘K` / `Ctrl K`), searchable Realm Switcher, outbound HMAC-SHA256 webhooks (categorized 150-event catalog) with transactional outbox, Audit Log filters (`action`, `actor`, `from`, `to`) with CSV/JSON export, transactional email providers (`Resend`, `SendGrid`, `Mailgun`, `Amazon SES`, `Custom SMTP`) with SSTI-free templates & sandboxed previews, Forward Auth outpost (`/realms/{realm}/outpost/auth`), JWT-authenticated `/api/v1/**` Admin REST API (optional OpenAPI/Swagger UI), complete JSON/YAML realm Export/Import (including org domains, access rules, full attack protection, customized email templates, and webhooks), User Account Portal, and multi-node-safe retention cleanup.

## Key Endpoints

| Endpoint | Purpose |
| --- | --- |
| `/admin` | Admin Console (requires `ADMIN` role in `master` realm; `⌘K` search, realms, users, clients, MFA, keys, audit) |
| `/admin/realms/{realm}/users/import` | Hash-preserving JSON/CSV bulk user import (`V52`) with dry-run preview |
| `/admin/realms/{realm}/permissions` | Realm Permissions (`V48`) and role-permission assignments |
| `/admin/realms/{realm}/delegated-admins` | Delegated Realm Admin (`REALM_ADMIN` / `REALM_VIEWER`) grants (`V49`) |
| `/admin/realms/{realm}/organizations` | B2B Organizations, members, groups, roles, invitations, connections, domains, and M2M access |
| `/admin/realms/{realm}/scim` | SCIM 2.0 Provisioning base URL and realm-wide / org-scoped bearer token management (`V56`) |
| `/admin/realms/{realm}/waitlist` & `/access-rules` | Access Mode waitlist queue and Email/Domain Allowlist & Blocklist management |
| `/admin/realms/{realm}/mfa` | Conditional MFA policy (`NEVER`/`ADMINS_ONLY`/`ALWAYS`), factor toggles, and Trusted Devices |
| `/admin/realms/{realm}/security-center` | Overview, Threat Monitoring, Blocked IPs, and Alert History |
| `/admin/realms/{realm}/branding` | Universal Login & Branding Studio (Visual Theme Studio & Text & Translations Studio, `V58`) |
| `/admin/realms/{realm}/email` | Email provider (`Resend`, `SendGrid`, `Mailgun`, `SES`, `SMTP`) and Templates editor |
| `/realms/{realm}/branding/theme.css` | Realm-specific Universal Login CSS variables (`--wb-*`, `V58`) |
| `/realms/{realm}/login` | Realm login (password, passkeys, social/OIDC IdPs, and links to passwordless email login) |
| `/realms/{realm}/login/email` & `/login/magic` | Passwordless Email OTP and Magic Link authentication |
| `/realms/{realm}/login/mfa` | Second-factor verification (TOTP, Recovery Codes, WebAuthn 2FA, Email OTP, Trusted Device opt-in) |
| `/realms/{realm}/waitlist` | Public waitlist submission when `access_mode = WAITLIST` |
| `/realms/{realm}/account` | User Account Portal (profile, passkeys, MFA, password, sessions, trusted devices, theme, language) |
| `/realms/{realm}/.well-known/openid-configuration` | Realm-specific OIDC Discovery document |
| `/realms/{realm}/oauth2/jwks` | Realm-specific JWKS (`RS256`, `ES256`, `EdDSA`/`Ed25519`) |
| `/realms/{realm}/scim/v2/**` | SCIM 2.0 Discovery, `/Users`, and `/Groups` endpoints (`application/scim+json`, `wscim_` bearer auth) |
| `/api/v1/realms/{realm}/**` | JWT-authenticated Admin REST API (`aud: "warden:admin-api"`) |
| `/actuator/health` | Liveness and readiness health probes |

## Environment Variables

All runtime settings are configured via environment variables (see [.env.example](.env.example)):

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `POSTGRES_DB` / `POSTGRES_USER` | No | `warden` | PostgreSQL database name and user (`compose.yaml`). |
| `POSTGRES_PASSWORD` | Yes (Compose) | — | PostgreSQL password wired to `WARDEN_DB_PASSWORD`. |
| `WARDEN_DB_URL` | Yes | `jdbc:postgresql://localhost:5432/warden` | PostgreSQL JDBC URL. |
| `WARDEN_DB_USERNAME` / `WARDEN_DB_PASSWORD` | Yes | `warden` / — | Database credentials. |
| `WARDEN_DB_POOL_MAX_SIZE` | No | `20` | HikariCP max pool size (`+1` dedicated `LISTEN/NOTIFY` connection outside pool when enabled). |
| `WARDEN_SECURITY_MASTER_KEY` | Yes* | — | 32-byte Base64 AES-256-GCM key (*or use `WARDEN_SECURITY_MASTER_KEY_FILE`, not both). |
| `WARDEN_SECURITY_MASTER_KEY_FILE` | No | — | Secret file path containing the 32-byte Base64 master key. |
| `WARDEN_SECURITY_MASTER_KEY_ID` | No | `k1` | Active master key identifier embedded in `v2:<keyId>:` envelopes (`[a-zA-Z0-9_-]{1,32}`). |
| `WARDEN_SECURITY_PREVIOUS_MASTER_KEYS` / `*_FILE` | No | — | Comma-separated `<keyId>:<base64>` read-only previous keys for zero-downtime rotation (inline or file, not both). |
| `WARDEN_SECURITY_MASTER_KEY_REENCRYPT_ON_STARTUP` | No | `false` | Opt-in idempotent startup batch re-encryption of long-lived encrypted tables to the active key ID. |
| `WARDEN_ARGON2_MAX_CONCURRENCY` | No | CPU cores | Max concurrent Argon2 hash/verify ops before `503` + `Retry-After`. |
| `WARDEN_ARGON2_ACQUIRE_TIMEOUT_MS` | No | `2000` | Wait timeout (ms) for an Argon2 concurrency permit. |
| `WARDEN_RATE_LIMIT_MAX_ENTRIES` | No | `100000` | Max tracked IP entries **per bucket** (`auth`, `token`, `admin_api`). |
| `WARDEN_RATE_LIMIT_ADMIN_API_CAPACITY` | No | `120` | Per-minute IP request capacity for `/api/v1/**`. |
| `WARDEN_BOOTSTRAP_ADMIN_USERNAME` | No | `admin` | Initial `master` realm admin username (`<username>@warden.local`). |
| `WARDEN_BOOTSTRAP_ADMIN_PASSWORD` | Recommended | — | Initial `master` realm admin password (must satisfy password policy). |
| `WARDEN_PORT` | No | `8080` | HTTP listen port. |
| `WARDEN_PUBLIC_URL` | Recommended | `http://localhost:8080` | Canonical public base URL for email links and default WebAuthn RP ID / origin. |
| `WARDEN_WEBAUTHN_RP_ID` / `WARDEN_WEBAUTHN_ALLOWED_ORIGINS` | No | Derived from `WARDEN_PUBLIC_URL` | Optional WebAuthn RP ID and comma-separated exact origin overrides. |
| `SERVER_FORWARD_HEADERS_STRATEGY` | No | `none` | Set to `framework` **only** behind a trusted reverse proxy overwriting `X-Forwarded-*`. |
| `WARDEN_EMAIL_ALLOW_INSECURE_TARGETS` | No | `false` | Allows `http://`/loopback SMTP targets (dev only; never enable in production). |
| `WARDEN_IDP_ALLOW_INSECURE_TARGETS` | No | `false` | Allows `http://`/loopback IdP targets (dev only; never enable in production). |
| `WARDEN_OIDC_BACKCHANNEL_LOGOUT_ENABLED` / `WARDEN_OIDC_BACKCHANNEL_LOGOUT_ALLOW_INSECURE_TARGETS` | No | `true` / `false` | OIDC Back-Channel Logout outbox worker toggle and dev-only loopback allowance. |
| `WARDEN_WEBHOOKS_ENABLED` / `WARDEN_WEBHOOKS_ALLOW_INSECURE_TARGETS` | No | `true` / `false` | Outbound webhook worker toggle and dev-only loopback allowance. |
| `WARDEN_IMPORT_SECRET_*` | No | — | Env var expansion allowlist for startup file imports (`WARDEN_IMPORT_LOCATIONS`). |
| `WARDEN_CACHE_PG_NOTIFY_ENABLED` | No | `true` | Multi-node Caffeine invalidation via PostgreSQL `LISTEN/NOTIFY`. |
| `WARDEN_RETENTION_ENABLED` / `WARDEN_RETENTION_INTERVAL` | No | `true` / `6h` | Multi-node-safe advisory-lock PostgreSQL retention cleanup worker. |
| `WARDEN_OPENAPI_ENABLED` / `WARDEN_SWAGGER_UI_ENABLED` | No | `false` | Enables `/v3/api-docs` and `/swagger-ui/index.html` for `/api/v1/**`. |
| `WARDEN_DNS_NAMESERVERS` / `WARDEN_DNS_TIMEOUT_MS` | No | OS / `3000` | Optional DNS overrides for pure-Java RFC 1035 TXT domain verification. |
| `WARDEN_HEALTH_SHOW_DETAILS` / `WARDEN_METRICS_PROMETHEUS_ACCESS` | No | `never` / `none` | Actuator health detail level and Prometheus endpoint access. |
| `WARDEN_LOG_FORMAT` | No | — | Structured logging format (`ecs`, `logstash`, `gelf`). |
| `WARDEN_SHUTDOWN_TIMEOUT` | No | `30s` | Graceful shutdown drain timeout. |
| `WARDEN_IMAGE` | No | `ghcr.io/yigitucun/warden:latest` | Container image override in `compose.yaml`. |

## 100k-User Benchmarks

Measured against the GraalVM Native Image (`warden:local-v1.0.2`, `cpus: 2.0`, `mem_limit: 1g`, default HikariCP pool `20` + 1 `LISTEN/NOTIFY` connection) and `postgres:18-alpine` (`PostgreSQL 18.7`, `cpus: 2.0`, `mem_limit: 2g`) using **`k6 v2.4.0`** inside an isolated Docker network.

| Scenario | Target Rate | p50 | p95 | p99 | Error % | Warden Peak RSS |
| --- | --- | --- | --- | --- | --- | --- |
| `jwks_discovery` | Up to `1,500 RPS` | `0.46 ms` | `0.71 ms` | `5.90 ms` | `0.00%` | `135.9 MiB` |
| `m2m_org_token` | Up to `300 RPS` | `7.86 ms` | `17.61 ms` | `43.95 ms` | `0.00%` | `72.2 MiB` |
| `token_introspect_userinfo` | `100 RPS` sustained | `5.03 ms` | `7.46 ms` | `26.85 ms` | `0.00%` | `69.8 MiB` |
| `org_member_search` (`v1.0.2`)* | `50 RPS` sustained | `6.90 ms` | `8.61 ms` | `12.76 ms` | `0.00%` | `168.5 MiB` |
| `password_login_pkce` (Argon2id)** | Up to `30 login/s` | `25.81 ms` | `183.33 ms` | `260.91 ms` | `0.00%` | `270.0 MiB` |

*\*Improved from `v1.0.1` (`p50 3,716.16 ms` / `p95 10,696.61 ms` / `11.00%` errors / `342` Hikari timeouts / `204.3%` peak DB CPU) after fixing the `V40` generic-plan index bypass (`17.9%` peak DB CPU, `0` timeouts).*
*\*\*Per-request latency across the 5-step Authorization Code + PKCE flow; end-to-end 5-step flow `p95` was `677.63 ms`.*

> See [benchmarks/README.md](benchmarks/README.md) for test conditions and reproduction steps.

## Quickstart Guides

- [Next.js (Auth.js)](docs/quickstarts/nextjs-authjs.md) — Authorization Code + PKCE integration for Next.js applications.
- [React SPA (PKCE)](docs/quickstarts/react-spa-pkce.md) — browser-based public client OAuth2/OIDC flow with PKCE.
- [Spring Boot](docs/quickstarts/spring-boot.md) — OAuth2 Login and JWT Resource Server setup with Spring Boot.
- [Admin REST API](docs/quickstarts/admin-rest-api.md) — authenticating and automating realm management via `/api/v1/**`.

## Production Operations Guides

- [Master Key Rotation Runbook](docs/master-key-rotation.md) — zero-downtime keyring rollout (`v1:` → `v2:<keyId>:`), AAD binding, HMAC continuity, and idempotent batch re-encryption.
- [Observability & Multi-Node HA Reference](docs/observability-and-ha.md) — Micrometer/Prometheus metric inventory, Kubernetes liveness/readiness probe isolation, PostgreSQL `LISTEN/NOTIFY`, and distributed `private_key_jwt` JTI replay protection.
- [Home Realm Discovery Guide](docs/home-realm-discovery.md) — per-realm identifier-first login, verified domain + org SSO policy routing, and anti-enumeration guarantees.
- [SCIM 2.0 Provisioning Guide](docs/scim-provisioning.md) — Okta & Microsoft Entra ID setup, realm-wide vs org-scoped bearer tokens, deprovisioning kill-switch, filter grammar, and Admin REST API examples.

## Reverse Proxy

Warden defaults to `server.forward-headers-strategy: none` so direct deployments cannot be spoofed via client-supplied `X-Forwarded-*` headers. Behind Traefik, Nginx, or Caddy, set `SERVER_FORWARD_HEADERS_STRATEGY=framework` (strictly overwriting client headers) and `WARDEN_PUBLIC_URL=https://auth.example.com`.

For **Forward Auth** (`/realms/{realm}/outpost/auth`) across sibling subdomains, configure `SERVER_SERVLET_SESSION_COOKIE_DOMAIN=.example.com`, `SERVER_SERVLET_SESSION_COOKIE_SECURE=true`, and `SERVER_SERVLET_SESSION_COOKIE_SAME_SITE=lax`.

For **mTLS client authentication**, `WardenX509ClientCertificateAuthenticationProvider` reads exclusively from `jakarta.servlet.request.X509Certificate` (ignoring spoofable proxy headers).

## Local Development

Prerequisites: Java 25, Node.js 24+, and Docker (for PostgreSQL and Testcontainers).

```bash
npm ci
npm run build
docker compose -f compose.dev.yaml up -d
./gradlew test --console=plain
./gradlew bootRun --args='--spring.profiles.active=dev'
docker build -t warden:local .
./gradlew bootBuildImage --imageName=warden:local
```

## Roadmap

- Fine-Grained Authorization (Resources, Permissions, and Policies)
- LDAP / Active Directory Federation
- Interactive `/setup` onboarding UI

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release notes and upgrade guidance.

## Security

See [SECURITY.md](SECURITY.md) for supported versions, private vulnerability reporting, and production hardening guidance.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Yiğit Ali Uçun.
