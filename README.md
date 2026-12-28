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

- **GraalVM Native Image:** Compiles to a standalone native binary container with fast cold starts (`1.295s`–`1.327s` startup measured on `warden:local-v1.0.1` / `v1.0.2` native containers, `0.017s` Flyway `V1`–`V41` validation / `0.564s` fresh migration) and a low memory footprint (`134.5 MiB` idle RSS, `465 MB` image) compared to traditional JVM IAM stacks.
- **PostgreSQL Only:** No Redis, no message broker, and no separate frontend deployment. Read-heavy configuration (realms, branding, forward auth, JWKS signing keys, OAuth2 clients, IdPs, attack protection settings, active IP blocks, email templates) is cached in-process with Caffeine and invalidated across nodes via PostgreSQL `LISTEN/NOTIFY` (`PgCacheInvalidationListener` holds 1 dedicated PostgreSQL connection outside the HikariCP pool when enabled, with short Caffeine TTLs as fallback); HTTP sessions are persisted in PostgreSQL via Spring Session JDBC. Flyway migrations cover `V1`–`V41` (`V27` requires the PostgreSQL `pg_trgm` extension via `CREATE EXTENSION IF NOT EXISTS pg_trgm` for trigram search indexes; `V39` adds Full B2B Organizations, `V40` adds `text_pattern_ops` B-Tree prefix search indexes, and `V41` adds SHA-256 hash-indexed + `v1:` encrypted `oauth2_authorizations` token storage and realm `sub_format`).
- **Server-Rendered UI:** Built with precompiled JTE templates, HTMX, Tailwind CSS `4.3.5`, and Basecoat CSS `1.5.2` — zero SPA bundle, strict `script-src 'self'` CSP (zero inline `<script>` tags or `on*=` handlers; `WardenCspHeaderWriter` widens CSP strictly for the active remote bot detection provider — Cloudflare Turnstile, Google reCAPTCHA v2, or hCaptcha — only when required, with zero third-party widening when disabled or using self-hosted `ALTCHA`), server-rendered SVG charts in Security Center with zero JS charting libraries, full offline asset delivery, and deterministic content-hashed asset versioning (`?v=<hash>` via `WardenAssets` without classpath scanning) served with `Cache-Control: public, max-age=31536000, immutable` (`VersionedStaticAssetCacheFilter`).

## Getting Started (Docker Compose)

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

- **UI Audit Fixes, Sidebar Command Search & Danger Zone Unification (`v1.1.1`, schema unchanged `V1`–`V41`):** Moved the **`⌘K` / `Ctrl K` command palette trigger** into the sidebar above `Overview`, restored the **`Realms`** link under `Organizations`, unified table card/toolbar/footer layouts across Admin Console, and resolved all P0/P1 UI audit findings: DOM-based `detectInvalidTab()` in `branding-preview.js` (fixes Turkish validation tab focus), replaced 5 inline `style=` bars with semantic `<progress class="warden-progress">`, eliminated `1440×900` right-edge clipping on `Users`, `Invitations`, and `Alert History`, aligned Security Center filter `<select>` heights to `32px`, unified all Danger Zone layouts (`border-destructive/50 bg-card`, `sm:items-center`) and `hx-confirm` dialog titles/labels (with neutral card styling for disabled clients' `Enable client` recovery), localized Turkish chart/header months via message keys (deterministic in GraalVM Native Image) plus `Credential stuffing` / `Password` / `Passkey` labels, removed nested dashed `.empty` borders inside Passkeys cards, added `data-variant="destructive"` to webhook delete menu items, replaced raw palette classes with semantic tokens, removed empty `src=""` preview `<img>` attributes, fixed `Email Templates` breadcrumb parent (`Settings`), and routed non-admin/unauthenticated 404s away from `/admin`.
- **Admin Header/Sidebar Redesign, Command Palette & UI Polish (`v1.1.0`, schema unchanged `V1`–`V41`):** Redesigned the Admin Console header into a single compact monochrome row with a searchable **Realm Switcher** popover (`Manage Realms` inside), Basecoat **`command` palette** (`⌘K` / `Ctrl K` with client-side `Jump to` and realm-scoped HTMX live search across Users, Clients, and Organizations via `GET /admin/command/search`), **`+` Quick Create** menu, **`?` Discovery & JWKS popover** with copy buttons, and Basecoat **`dropdown-menu` Avatar** consolidating Account, Language (`EN`/`TR`), Theme (`Light`/`Dark`/`System`), and `Sign out`. Simplified the sidebar by moving the realm selector and profile block into the header while preserving all 22 routes across collapsible `Directory` and `Settings` groups (auto-expanded on active child routes). Cleaned up the Account Portal header to show only `← Admin Console` (for admins; empty right side for non-admins) and moved `Sign out` (`POST` + CSRF + `hx-boost="false"`) into a quiet bottom `Session` row in the profile body. Aligned `Disable client` and `Delete API` Danger Zone headings to `text-destructive`.
- **`HX-Trigger` Non-ASCII Header Escaping (`v1.0.3`, schema unchanged `V1`–`V41`):** Escapes non-ASCII UTF-16 code units as lowercase `\uXXXX` in `WardenToastHeaders` so Tomcat 11 never drops localized (e.g., Turkish `ş`/`ı`/`ğ`/`İ`/`Ğ`/`Ş`) `HX-Trigger` toast headers with `UnmappableCharacterException`.
- **Org Member Search Index Fix & 100k-User Benchmarks (`v1.0.2`, schema unchanged `V1`–`V41`):**
  - **Fixed `V40` Prefix Index Bypass (`OrganizationQueryRepository.findMemberCandidates`):** Replaced `LOWER(...) LIKE :prefix ESCAPE '\'` + `ORDER BY u.username ASC, u.id ASC` with `text_pattern_ops` range predicates (`~>=~` / `~<~` using Unicode code-point upper bounds, skipping the UTF-16 surrogate gap) and `ORDER BY LOWER(u.username) COLLATE "C" ASC, u.id ASC`. This eliminates both the `uq_users_realm_username` scan bypass and PgJDBC generic-plan `Parallel Seq Scan` fallback on PostgreSQL 18 (`en_US.utf8`), ensuring both `idx_users_realm_lower_username_prefix` and `idx_users_realm_lower_email_prefix` are used on every query with zero schema changes.
  - **Reproducible 100k-User k6 Benchmark Suite (`benchmarks/`):** Added an isolated Docker Compose + `generate_series` seed (`100,000` users, `1,000` orgs, `50,000` memberships) and `k6 v2.4.0` suite with committed JSON summaries. At `50 RPS`, `org_member_search` improved from `p95 10.69s` / `11%` errors / `342` Hikari timeouts (`v1.0.1`) to `p95 8.61 ms` / `0%` errors / `0` timeouts (`v1.0.2`), cutting DB CPU from `204.3%` peak to `17.9%` peak.
- **Security Hardening, `V41` Token Hashing/Encryption, `subFormat` & UI/JS Fixes (`v1.0.1`, `V41`):**
  - **OAuth2 Token Hashing & Encryption (`V41__oauth2_token_hashing_and_sub_format.sql`):** All indexed `oauth2_authorizations` token/code/state columns now store SHA-256 hex digests (`*_hash`, `VARCHAR(64)`) for B-Tree lookup and AES-256-GCM encrypted ciphertexts (`v1:` prefix via `KeyEncryptionService`), eliminating plaintext tokens at rest and fixing PostgreSQL's `2,704`-byte B-Tree index limit on large RS256 JWTs (`6.9 KB` JWT verified live). Legacy unprefixed plaintext rows remain readable until expiration for zero-downtime upgrades.
  - **OIDC Standard Claims & `subFormat` Policy:** Emits scoped `email`/`email_verified` (`email` scope) and `profile` claims (`preferred_username`, `given_name`, `family_name`, `name`). Adds per-realm `sub_format` (`UUID` | `USERNAME`) in Realm Settings and `RealmConfigDocument`: migrated realms default to `USERNAME`, **newly created realms default to `UUID`** (immutable `user.id()`), and M2M `client_credentials` tokens keep `sub = client_id`.
  - **P0/P1 Security Hardening:** Cross-realm OAuth2/device-verification isolation (`RealmPrincipalEnforcementFilter`), HTTP/UI realm import `${ENV_VAR}` resolution disabled (startup file import allowlisted to `WARDEN_IMPORT_SECRET_*`), strict Admin API `aud: ["warden:admin-api"]` + reserved `warden:` scope prefix + `admin_api` rate-limit bucket, `IpBlockEnforcementFilter` / `UserSessionRevocationFilter` / `MfaEnforcementFilter` wired onto OAuth2 & Admin API chains, external OIDC `id_token` JWS signature/`iss`/`aud`/`exp`/`nonce`/`sub` verification, DNS-rebinding-safe pinned outbound HTTP client (Webhook, IdP, Client JWKS; plain `http://` rejected by default via `WARDEN_IDP_ALLOW_INSECURE_TARGETS=false`), non-transactional Argon2/SMTP I/O in invitations & Email MFA, existing-user org invite brute-force lockout protection, and link-scanner-safe `GET` confirm + `POST` consume `/realms/{realm}/verify-email`. Scoped `form-action` CSP preserves `script-src 'self'` across OAuth2 login/consent flows.
  - **UI/JS & Live-QA Fixes:** Account Portal header `Sign out` (`POST`, `hx-boost="false"`), `hx-boost="false"` on realm export downloads, `passkeys.js` `wardenOpenConfirmDialog` fix, deduplicated `[data-auto-submit]` handler, dynamic `<html lang>` + EN/TR header locale switcher, `hx-boost` `<meta name="_csrf">` sync, `admin.js` `CustomEvent('warden:load')`, fixed `"Signing in to <Org>"` banner (missing `{0}` placeholder) with `Create an account` hidden in org context, and fixed mobile `390×844` `Toggle theme` button (auto-closing SSR sidebar & header `z-10`).
  - **Upgrade Notes:** Back up the database before applying `V41`; Admin API M2M tokens must carry `aud: "warden:admin-api"` and custom external APIs may not use the `warden:` prefix; HTTP realm imports no longer expand `${ENV_VAR}`; plain `http://` IdP URLs are rejected by default; email verification now requires `POST` confirmation.
- **Full B2B Organizations, Auth0-Style Admin Navigation & Native Hardening (`v1.0.0`, `V39`–`V40`):**
  - **Full B2B Organizations (`/admin/realms/{realm}/organizations`):** Top-level `Organizations` and `Machine-To-Machine Access (Any Organization)` tabs, plus 9 org-detail tabs: `Overview` (`Basic Info`, Auth0-style `Branding` with live Mock UI Preview & monogram fallback, `Metadata` key/value up to 25 entries, `Danger Zone` alert-dialog deleting links without deleting realm users), `Members` (scalable `LIMIT 25` + `NOT EXISTS` prefix search backed by `V40` `text_pattern_ops` B-Tree indexes), `Groups` (linked flat realm groups inheriting org roles), `Roles` (org-scoped custom roles isolated from realm roles), `Invitations` (reusing `user_invitations` with nullable `organization_id`, required app, optional connection/org roles, new-user + existing-user proof-based accept, `organization.*` template variables), `Connections` (blocks adding/enabling realm-disabled connections with HTTP `422`), `Applications` (`Block`/`Allow Third-Party Access` + `Per-Application Access`), `Domains` (DNS TXT verification + verified-only `Organization Discovery`), and `Machine-To-Machine Access`.
  - **OAuth2, Client `Login Experience` & JWT Claims:** Client settings for `INDIVIDUALS` (default), `BUSINESS_USERS`, and `BOTH` (+ `showOrgPrompt`), `/oauth2/authorize?organization=...`, branded `/realms/{realm}/login/organization` discovery flow, org-scoped M2M `client_credentials` (explicit or Any-Org grants), and JWT / ID Token claims: `org_id`, `org_name`, `org_roles` on org user tokens; `org_id`, `org_name` on org M2M tokens; omitted on non-org logins.
  - **Auth0-Style Admin Navigation:** Reorganized sidebar into `Home`, `Applications` (`Applications`, `APIs`), `Authentication` (`Identity Providers`, `Forward Auth`), standalone `Organizations`, `User Management` (`Users`, `Invitations`, `Groups`, `Roles`), `Branding` (`Branding`, `Email Templates`, `Email Delivery`), `Security` (`Attack Protection`, `Multi-factor Auth`, `Security Center`, `Signing Keys`), standalone `Webhooks`, `Monitoring` (`Audit Logs`, `Sessions`), bottom `Settings` (`/admin/realms/{realm}`), and `Manage Realms` (`/admin/realms`) with distinct active states and persistent collapse state.
  - **REST API, Export/Import & Audit:** `/api/v1/realms/{realm}/organizations/**`, backward-compatible `RealmConfigDocument` export/import for org definitions & client `loginExperience` / `allowAnyOrgM2m` (ephemeral invitations excluded), 27 new `AuditAction` events (`ORGANIZATION_*`, `ANY_ORGANIZATION_M2M_ACCESS_UPDATED`), and EN/TR i18n parity.
  - **GraalVM Native Hardening:** Pure-Java RFC 1035 UDP + TCP-on-TC DNS TXT resolver (`NativeDnsTxtResolver`, configurable via `warden.dns.{nameservers,timeout-ms}`, zero JNDI), static Spring Security 7 Jackson 3 module registration in `WardenOAuth2AuthorizationService`, and unconditional reachability metadata for 11 OAuth2 core types in `reachability-metadata.json`.
  - **UI & Verification:** Basecoat `1.5.2` `.input-group` search alignment, `CustomEvent` HTMX-2-safe member candidate loading, theme-scoped branding CSS (`:root:not(.dark)` / `.dark`), real Mailpit org-invite E2E (new + existing user), Auth Code + PKCE & M2M JWT verification, native DNS TXT handling, and Dark/Light Desktop/Mobile QA.
- **User Invitations, Email MFA, Realm MFA Policy & `.well-known` App Links (`v0.9.0`, `V38`):**
  - **User Invitations (`USER_INVITATION`):** Admin UI (`/admin/realms/{realm}/invitations`, single + batch up to 5 rows, optional application redirect selection, `Resend` with token rotation & cooldown, `Revoke` via Basecoat `alert-dialog`), REST API (`/api/v1/realms/{realm}/invitations`), and public accept flow (`/realms/{realm}/invitations/accept` — `GET` never mutates state, `POST` atomically consumes single-use token, creates user with `email_verified=true`, and assigns pre-selected roles).
  - **Email MFA & Realm MFA Policy:** New `Email` MFA factor (`4–10` digit OTP, `5–60` min lifetime, `/admin/realms/{realm}/mfa/email` + Account Portal `Security` tab toggle), `Multi-factor Auth` overview (`/admin/realms/{realm}/mfa`) with `Never` / `Always` policy Choice cards, mandatory MFA enforcement (including non-UV passkeys and admin self-lockout guard), and two new `EmailTemplateKey` templates (`USER_INVITATION`, `EMAIL_MFA_CODE`) with EN/TR previews.
  - **`.well-known` Native App Links (`V37` Completion):** Stateless `GET /.well-known/apple-app-site-association` and `GET /.well-known/assetlinks.json` (`200 OK`, `application/json`, `Cache-Control: public, max-age=300`, no redirects, enabled clients/realms only).
  - **Native Email Delivery & UX Cleanup:** Fixed swapped `ParsedFromAddress` arguments in `RoutingEmailSender` (which broke plain `fromAddress` + `fromName` across all providers), registered Jakarta Mail / Activation SPI resources & reflection hints in `WardenRuntimeHints` for GraalVM native images, hardened unauthenticated plain SMTP (`mail.smtp.auth=false`, `mail.smtp.sasl.enable=false`), added secret-redacted `WARN` logging on delivery failures, verified real end-to-end delivery against Mailpit (`mailpit:1025`), and streamlined the `Email delivery` UI (`Enable email delivery` wording, removed duplicate badges & duplicate test button).
  - **Export/Import & Audit:** Backward-compatible `RealmConfigDocument` support for Email MFA settings and `mfaPolicy` (ephemeral invitations/challenges excluded), plus 11 new `AuditAction` values (`USER_INVITED`, `USER_INVITATION_RESENT`, `USER_INVITATION_REVOKED`, `USER_INVITATION_ACCEPTED`, `EMAIL_MFA_CONFIG_UPDATED`, `EMAIL_MFA_ENROLLED`, `EMAIL_MFA_DISABLED`, `EMAIL_MFA_CHALLENGE_SENT`, `EMAIL_MFA_VERIFIED`, `EMAIL_MFA_FAILED`, `MFA_POLICY_UPDATED`).
- **Multi-Realm OAuth2 & OpenID Connect:** Isolated realms with realm-specific issuers, Authorization Code + PKCE, Client Credentials, Device Authorization Flow (RFC 8628), OIDC Discovery, JWKS rotation/revocation, UserInfo, Token Revocation, Introspection, and refresh token rotation (Spring Authorization Server).
- **OAuth2 User Consent UI:** Branded per-realm authorization consent screen with scope details and connected application revocation in the User Account Portal.
- **Realm Branding & Live Preview:** Per-realm logo, colors, display customization, themed auth layout, and live preview in the Admin Console.
- **Forward Auth Outpost:** Multi-realm `/realms/{realm}/outpost/auth` endpoint for reverse proxies (Traefik, Nginx, Caddy) with per-realm Admin Console settings.
- **Outbound Webhooks:** HMAC-SHA256 signed event delivery backed by a PostgreSQL transactional outbox, SSRF target validation, delivery history, and Alert Dialog delete confirmation.
- **Client Platform (`V32`–`V34`, `V37`, expanded in `v0.8.2`–`v0.8.3`):** Expanded per-client management, API access control, and login connection enforcement:
  - **Basecoat `1.5.2` `nova` Alignment (`v0.8.3`):** Switched theme from `vega` to `nova`. Aligned all 14 regular form dialogs to `.dialog > div > header/section/footer` (full-bleed tinted `border-t` footer bar) and destructive confirmations (`confirm_dialog.jte`, `#email-reset-dialog`) to native `.alert-dialog[role="alertdialog"]` (no `X` close button, no backdrop-click dismissal, icon `<figure>`). Migrated all custom `.warden-radio-card` and bordered switch wrappers to native Basecoat Choice cards (`label > .field[data-orientation="horizontal"]`), migrated `Add Identity Provider` to `.card[data-size="sm"]` with flat `Configure ->` footer alignment, and updated `statusBadge.jte` to clean translucent tints across Dark & Light (fixing muddy dark-mode `warning`/`Unverified` pills).
  - **Client Detail & Create Modal Cleanup (`v0.8.3`):** Reshaped the Client detail header into a clean 2-line Auth0 layout (monogram, display name on line 1, app type + `Client ID` pill with bare copy icon outside on line 2, single status badge on right; redundant Danger zone status badge removed). Removed `Client ID` input from the Create Client modal and added server-side `SecureRandom` 32-char Base62 generation (explicit `clientId` remains supported on REST API, `RealmImportService`, and legacy POSTs); spaced `Choose an application type` properly with localized `<legend>` + `<p>`.
  - **Bot Detection, Email Cards & i18n Parity (`v0.8.3`):** Removed noisy secondary badges from `Bot Detection` (adding crisp local inline SVG icons for Cloudflare, ALTCHA, Google, and hCaptcha) and `Email Provider` (`HTTP API` / `SMTP` removed). Added missing `admin.users.danger.confirm`, `admin.clients.danger.confirm`, and `admin.idp.danger.confirm` keys (EN & TR) plus `I18nMessageKeysTest` guarding EN/TR parity and static template keys. Cleaned a leftover hidden `value="false"` input in `blockedIps.jte`.
  - **Auth0-Style Create Client Modal (`v0.8.2`):** `+ Create client` opens a Basecoat `<dialog>` (`#create-client-dialog`) with a `Third-party application` switch (server-side `firstParty=false` + `requireConsent=true`), an app type picker (`Native`, `SPA`, `Regular Web`, `M2M`, plus compact `Generic`), immediate redirect to the tabbed detail page with one-time flash secret reveal (never in URL/logs), and `/admin/realms/{realm}/clients/new` redirecting to `/clients?create=1`. Draft `authorization_code` clients with empty `redirectUris` fail closed (returning HTTP `400` `[invalid_request]` on `/oauth2/authorize` while preserving any other configured non-redirect grants).
  - **Client Detail Polish & Danger Zone (`v0.8.2`):** Monogram header with copyable `Client ID`, consistent `← Back to clients` link, full-width `Settings` `border-t` dividers, and **`Danger Zone`** (`Disable`/`Enable` with `hx-swap-oob` header status badge sync + `Delete` confirmation).
  - **Native Application IDs (`V37`):** Nullable `ios_team_id`, `ios_bundle_id`, `android_package_name`, and `android_sha256_fingerprints` columns on `oauth2_clients`, managed via the `URLs` tab (`iOS` | `Android` toggle preserving cross-tab state and `422` validation), Client REST API, and backward-compatible `RealmConfigDocument` export/import. *(Served via stateless `/.well-known/apple-app-site-association` and `/.well-known/assetlinks.json` endpoints added in `v0.9.0`.)*
  - **Categorized `Connections` & i18n Fix (`v0.8.2`):** Grouped into `Database`, `Passwordless`, `Social`, and `Enterprise` with `.empty` state setup links (all 10 `IdentityProviderType` values covered, preserving the last-connection `422` guard), plus the missing `admin.realms.danger.confirm` EN/TR localization fix.
  - **Client Settings, URLs & Credentials (`V32`):** 5-tab console (`Settings`, `URLs`, `Credentials`, `API Access`, `Connections`), `application_type` (`REGULAR_WEB`, `SPA`, `NATIVE`, `M2M`, `GENERIC`), `first_party` boolean flag (First-party / Third-party consent behavior), `allowed_web_origins`, `application_login_uri`, optional **Non-Verifiable Callback URI Confirmation** (realm default + client override), zero-downtime overlapping **Secret Rotation** (one-time reveal, TTL, revoke, no legacy fallback after revocation/expiry or switch to `none`), **`private_key_jwt` (RFC 7523)** with inline public JWKs (max 4 active keys/certs, private key rejection) or SSRF/DNS-rebinding-hardened `jwk_set_url` (`PinnedAddressSslSocketFactory`, `Proxy.NO_PROXY`, redirects disabled) + bounded single-node Caffeine `jti` replay cache (`WardenJwtAssertionReplayCache`; multi-replica caveat; `Spring Security 7.1`'s `private_key_jwt` converter requires `client_id`), and **mTLS** (`tls_client_auth` & `self_signed_tls_client_auth`, full-chain `checkValidity()`, constant-time pinned key check, `cnf.x5t#S256` bound access tokens; `WardenX509ClientCertificateAuthenticationProvider` reads only `jakarta.servlet.request.X509Certificate`, ignoring spoofable headers).
  - **API Access & Resource Servers (`V33`):** Realm-scoped **APIs** (`/admin/realms/{realm}/apis`), scope management with atomic pruning on delete, independent `USER_DELEGATED` / `CLIENT_M2M` grants, RFC 8707 `resource` validation (`invalid_target` / `invalid_scope`), exact `aud` + minimum non-null TTL override, refresh-token preservation and non-escalation (including refresh without `resource`), consent screen display, and REST endpoints (`/api/v1/realms/{realm}/resource-servers`, `/api/v1/realms/{realm}/clients/{clientId}/api-access`).
  - **Per-Client Connections (`V34`):** Per-client Password, Passkey (primary passwordless login only — `TOTP` / recovery-code MFA 2nd factor via `MfaLoginController` unaffected), and External IdP toggles enforced server-side across `GET`/`POST /realms/{realm}/login`, passkey login, and IdP initiation/callback via `ClientKeyResolver.resolvePendingOAuth2ClientId(...)`, plus `/api/v1/realms/{realm}/clients/{clientId}/connections`. Direct Admin Console / Account Portal logins continue using realm settings.
  - **Audit & Webhook Events:** Adds 11 events to `AuditAction` and `WebhookEventCatalog`: `CLIENT_SECRET_CREATED`, `CLIENT_SECRET_REVOKED`, `CLIENT_CREDENTIAL_ADDED`, `CLIENT_CREDENTIAL_REVOKED`, `RESOURCE_SERVER_CREATED`, `RESOURCE_SERVER_UPDATED`, `RESOURCE_SERVER_DELETED`, `RESOURCE_SERVER_SCOPE_ADDED`, `RESOURCE_SERVER_SCOPE_REMOVED`, `CLIENT_API_ACCESS_UPDATED`, and `CLIENT_CONNECTIONS_UPDATED`.
- **Admin REST API & OpenAPI / Swagger UI:** JWT-authenticated `/api/v1/**` management endpoints (realms, users, clients, resource servers, client API access, client connections, roles, groups, IdPs, branding, forward auth, SMTP, sessions, audit logs, export/import, webhooks, and JWK signing keys) with optional OpenAPI 3 (`/v3/api-docs`) and Swagger UI (`/swagger-ui/index.html`).
- **Realm Export / Import & Startup Seeding:** JSON and YAML realm configuration export, import with merge/skip strategies, and automated startup seeding — with backward-compatible `RealmConfigDocument` support covering client settings, URLs, credentials metadata, resource servers, API access grants, and per-client connection controls.
- **Attack Protection (`V28`–`V29`, `V35`):** Master-detail per-realm security controls at `/admin/realms/{realm}/attack-protection`:
  - **Bot Detection (`V35`):** Multi-provider `.warden-radio-card` picker (backward-compatible with existing Turnstile rows) supporting **Cloudflare Turnstile** (default), **ALTCHA** (self-hosted SHA-256 PoW + HMAC-SHA-256 using domain-separated subkey `warden.bot.altcha.hmac.v1`, bounded single-node Caffeine replay cache `50,000` entries / `35m` TTL — multi-replica caveat, and bundled CSP-safe `/js/warden-altcha.js` requiring `HTTPS` or `http://localhost` for `window.crypto.subtle`), **Google reCAPTCHA v2**, and **hCaptcha**. Includes per-flow policy (`NEVER` / `AFTER_FAILURES` / `ALWAYS`) for login, signup, and password reset, fail-open toggle, strict per-provider dynamic CSP widening (zero third-party widening when `ALTCHA` or disabled), write-only AES-256-GCM encrypted secret, and per-feature IPv4/IPv6/CIDR allowlist.
  - **Suspicious IP Throttling:** Caffeine-bounded tracker, `MONITORING` (alert/metric only) vs `ACTIVE` (auto-block + `429`) modes, `Default` / `Custom` thresholds, and IPv4/IPv6/CIDR allowlist (`/admin/**`, `/actuator/**`, and `/error/**` are excluded from IP blocking).
  - **Brute-Force Protection:** Single-account lockout with `Default` / `Custom` thresholds and IPv4/IPv6/CIDR allowlist.
  - **Breached Password Detection:** Have I Been Pwned (HIBP) k-anonymity API (`Add-Padding: true`, 5-char SHA-1 prefix only) with `WARN` / `BLOCK` actions, per-flow toggles (`signup`, `password_reset`, `password_change` — intentionally not on login), timeout/fail-open settings, and inline `Test Connection` check.
  - Pure-JDK, DNS-free `IpAllowListMatcher` and proxy-safe `ClientIpResolver`.
- **Security Center:** Realm-scoped observability and incident response at `/admin/realms/{realm}/security-center` (`V30` indexes) with **Overview**, **Threat Monitoring**, **Blocked IPs** (manual IPv4/IPv6 block/unblock, TTL presets or permanent, allowlist priority warning, `LISTEN/NOTIFY` invalidation), and **Alert History** (filters, pagination, `Acknowledge`/`Resolve`, escaped `metadata_json` details). Includes `24h` / `7d` / `30d` / `90d` time ranges, multi-select `Application` & `Connection` filters, `ClientKeyResolver` cardinality hardening (`SavedRequest` + cached `isKnownClientId`), and server-rendered SVG charts with zero JS charting libraries.
- **IP Rate Limiting:** Caffeine-backed, proxy-safe (`getRemoteAddr()`) per-node rate limiting for auth and OAuth2 token/introspect/revoke endpoints with `Retry-After`, CSP-safe `429` responses, and flood-protected `RATE_LIMIT_EXCEEDED` audit logging (`WARDEN_RATE_LIMIT_MAX_ENTRIES` applies per bucket, i.e. `2 * max-entries` total across `auth` and `token`; for multi-replica deployments, also enforce rate limits at your reverse proxy or ingress).
- **User Groups & Role Inheritance:** Flat, realm-isolated groups with effective role inheritance (direct + group-inherited union), Admin UI views showing direct vs. inherited role badges, and Basecoat `<dialog>` multi-select bulk assignment modals (searchable, paginated candidate lists, up to 50 IDs per request).
- **OIDC `groups` & `roles` Claims:** Emits sorted, deduplicated `roles` and `groups` claims in Access Tokens, ID Tokens, and `/userinfo` via the `groups` scope or per-client `includeGroupsClaim` toggle.
- **Passkeys / WebAuthn Authentication:** Passwordless WebAuthn/Passkey registration and sign-in (`webauthn4j-core`, per-realm enablement, Account Portal & Admin Console management, UV-aware MFA satisfaction, post-assertion email verification enforcement, rate limiting, and strict-CSP client JS).
- **Custom Error Handling & Strict CSP:** Branded HTML/JSON error pages (`400`–`5xx`) without stack-trace leaks, role-aware default redirects (`/` → `/admin` for `master` admins, `/realms/{realm}/account` for standard users), Account Portal fallback on `403` responses, and strict `script-src 'self'` CSP compliance.
- **Social Login & External IdPs:** Built-in presets for **Google**, **GitHub**, **Microsoft**, **Discord**, **GitLab**, **LinkedIn**, **Facebook**, and **X (Twitter)** with **PKCE (`S256`)**, plus unlimited **Generic OIDC** and **Generic OAuth2** providers, encrypted client secrets, CSRF `state` / OIDC `nonce` checks, and automatic user provisioning.
- **RBAC:** Realm-scoped roles, user role assignments, and JWT role claims.
- **TOTP MFA & Recovery Codes:** RFC 6238 authenticator enrollment with local inline SVG QR codes, 3+3 Input OTP challenge with recovery code toggle, replay protection, single-use hashed recovery codes, and optional realm-wide MFA enforcement.
- **Admin Console & Activity Dashboard:** Server-side paginated Data Tables (`Users`, `Groups`, `Roles`, `Clients`, `Audit Logs`, `Sessions`), tabbed user and group management with Basecoat `<dialog>` bulk assignment modals, strict-CSP Basecoat toast notifications and loading spinners, and `7d` / `30d` / `90d` Activity charts (Daily Active Users, Successful Logins, Signups, Failed Logins). In **`v0.8.1`**: unified semantic status badges via shared `tag/statusBadge.jte` (`success`, `neutral`, `danger`, `info`, `warning` tinted pills with no dots; metadata tags stay neutral), `Realms` moved into the `Active realm` dropdown (`Manage realms` / `Create realm`), redundant `MANAGEMENT` heading removed, collapsible sidebar groups with `localStorage` persistence across `hx-boost`, and unified **`Email`** navigation (`/admin/realms/{realm}/email` with `Provider` | `Templates` tabs; `/admin/realms/{realm}/email-templates` remains backward-compatible).
- **Self-Service & Account Portal:** User profile editing, password changes with CSP-safe visibility toggle, Passkeys & MFA management, active session revocation, active realm preservation when returning to Admin Console, self-registration with enabled social/OIDC IdP buttons, post-authentication email verification feedback, and anti-enumeration password reset.
- **Transactional Email, Providers & Templates (`V13`, `V31`, `V36`):** Unified Email console at `/admin/realms/{realm}/email` (`Provider` | `Templates` tabs; `/admin/realms/{realm}/email-templates` remains backward-compatible). `V36` (backward-compatible with existing `V13` SMTP rows) adds zero-SDK Spring `RestClient` HTTP transports for **Resend** (`POST https://api.resend.com/emails`), **SendGrid** (Global & EU), and **Mailgun** (US & EU), plus **Amazon SES (SMTP)** (`email-smtp.<region>.amazonaws.com`) and **Custom SMTP**, with write-only AES-256-GCM encrypted secrets (`api_key_encrypted` / `encrypted_password`), provider-switch secret clearing, and error redaction. Realm-scoped **Email Templates** (`V31`) cover 5 wired templates (`VERIFICATION_EMAIL`, `PASSWORD_RESET`, `WELCOME_EMAIL`, `BLOCKED_ACCOUNT`, `PASSWORD_BREACH_ALERT`, seeded via backfill and `RealmCreatedEvent`), featuring an SSTI-free single-pass `{{ variable }}` renderer with allowlist, HTML escaping, CRLF header stripping, and strict URL/open-redirect validation; a 2-column editor with `<iframe sandbox="">` live preview (hydrated safely via `data-email-preview-source`); searchable variable modal; `Send Test` and `Reset` actions; and Caffeine caching with PostgreSQL `LISTEN/NOTIFY` invalidation.
- **Dark / Light Theme & i18n:** System-aware Dark / Light mode and full **English (`en`)** + **Turkish (`tr`)** localization.
- **Security & Performance:** Argon2 password hashing, AES-256-GCM encryption at rest, brute-force lockout, password policies, open-redirect hardening (`SafeRedirectValidator`), human-readable security audit logging, and built-in Caffeine in-memory caching.

## Key Endpoints

| Endpoint | Purpose |
| --- | --- |
| `/admin` | Admin Console (requires `ADMIN` role in `master` realm) |
| `/admin/realms/{realm}/organizations` | Realm-scoped B2B Organizations, roles, members, groups, invitations, connections, domains, and M2M access |
| `/admin/realms/{realm}/apis` | Realm-scoped APIs (Resource Servers), scopes, and client access overview |
| `/admin/realms/{realm}/attack-protection` | Per-realm Attack Protection settings (Bot Detection, IP Throttling, Brute-Force, Breached Passwords) |
| `/admin/realms/{realm}/security-center` | Realm Security Center (Overview, Threat Monitoring, Blocked IPs, Alert History) |
| `/admin/realms/{realm}/email` | Per-realm Email console (`Provider` and `Templates` tabs; `/admin/realms/{realm}/email-templates` remains backward-compatible) |
| `/admin/realms/{realm}/email-templates` | Per-realm Email Templates editor, live preview, and test delivery (backward-compatible direct route) |
| `/realms/{realm}/login` | Realm login page (local, passkeys, and enabled social/OIDC IdPs) |
| `/realms/{realm}/login/organization` | Branded Organization Discovery and organization-scoped login flow |
| `/realms/{realm}/account` | User Account Portal (profile, passkeys, MFA, theme, language, sessions) |
| `/realms/{realm}/.well-known/openid-configuration` | Realm-specific OIDC Discovery document |
| `/realms/{realm}/.well-known/jwks.json` | Realm-specific JSON Web Key Set (JWKS) |
| `/api/v1/realms/{realm}/organizations/**` | Admin REST API for organizations, roles, members, groups, invitations, connections, applications, domains, and M2M access |
| `/api/v1/realms/{realm}/resource-servers` | Admin REST API for resource servers and scopes |
| `/api/v1/realms/{realm}/clients/{clientId}/api-access` and `/connections` | Admin REST API for per-client API access grants and connection controls |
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
| `WARDEN_SECURITY_MASTER_KEY` | Yes* | — | 32-byte Base64 AES-256-GCM key for JWKS private keys, TOTP secrets, SMTP passwords, email provider API keys, IdP client secrets, bot detection provider secrets, and derived ALTCHA HMAC subkeys (*or use `WARDEN_SECURITY_MASTER_KEY_FILE`, not both). |
| `WARDEN_SECURITY_MASTER_KEY_FILE` | No | — | Path to a secret file containing the 32-byte Base64 master key (ideal for Docker/Kubernetes secrets). Mutually exclusive with `WARDEN_SECURITY_MASTER_KEY`. |
| `WARDEN_ARGON2_MAX_CONCURRENCY` | No | Available CPU cores | Maximum concurrent Argon2 hash/verify operations permitted by the semaphore bulkhead before returning `503 Service Unavailable` with `Retry-After`. |
| `WARDEN_ARGON2_ACQUIRE_TIMEOUT_MS` | No | `2000` | Maximum time in milliseconds to wait for an Argon2 concurrency permit before rejecting with `503`. |
| `WARDEN_RATE_LIMIT_MAX_ENTRIES` | No | `100000` | Max tracked IP entries **per bucket** (`auth`, `token`, and `admin_api` separately, so total budget is `3 * max-entries` per node). In multi-replica deployments, also apply rate limiting at the reverse proxy/ingress layer. |
| `WARDEN_RATE_LIMIT_ADMIN_API_CAPACITY` | No | `120` | Per-minute IP request capacity for the `/api/v1/**` Admin API rate-limit bucket (`warden.rate-limit.admin-api.capacity`). |
| `WARDEN_IDP_ALLOW_INSECURE_TARGETS` | No | `false` | Allows `http://` and loopback external IdP target URLs (`warden.idp.allow-insecure-targets`). Never enable in production. |
| `WARDEN_IMPORT_SECRET_*` | No | — | Prefix allowlist for environment variable expansion during startup file-based realm import (`WARDEN_IMPORT_LOCATIONS`). HTTP/UI realm imports never expand `${ENV_VAR}`. |
| `WARDEN_RATE_LIMIT_SUSPICIOUS_IP_MAX_ENTRIES` | No | `50000` | Max tracked IP/username entries in the Caffeine-bounded Suspicious IP Throttling tracker per node. |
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
| `WARDEN_RETENTION_SECURITY_METRIC_BUCKET_MAX_AGE` | No | `90d` | Retention window for Security Center `security_metric_buckets` (`0s` disables). |
| `WARDEN_RETENTION_SECURITY_RESOLVED_ALERT_MAX_AGE` | No | `90d` | Retention window for resolved `security_alerts` (`0s` disables). |
| `WARDEN_RETENTION_SECURITY_IP_BLOCK_CLEANUP_ENABLED` | No | `true` | Automatically cleans up expired `security_ip_blocks`. |
| `WARDEN_OPENAPI_ENABLED` | No | `false` | Enables OpenAPI 3 specification at `/v3/api-docs` (scoped to `/api/v1/**`). |
| `WARDEN_SWAGGER_UI_ENABLED` | No | `false` | Enables Swagger UI at `/swagger-ui/index.html` (requires `WARDEN_OPENAPI_ENABLED=true`). |
| `WARDEN_CACHE_PG_NOTIFY_ENABLED` | No | `true` | Enables multi-node Caffeine cache invalidation via PostgreSQL `LISTEN/NOTIFY` (`warden.cache.pg-notify.enabled`). Holds 1 dedicated PostgreSQL connection outside HikariCP; set to `false` for PgBouncer transaction pooling (short Caffeine TTLs serve as fallback). |
| `WARDEN_WEBHOOKS_ENABLED` | No | `true` | Enables outbound HMAC-SHA256 signed webhooks and the PostgreSQL outbox delivery worker (`warden.webhooks.enabled`). |
| `WARDEN_WEBHOOKS_ALLOW_INSECURE_TARGETS` | No | `false` | Allows `http://` and loopback (`127.0.0.0/8`, `::1`) webhook target URLs for local dev/testing only. Never enable in production. |
| `WARDEN_DNS_NAMESERVERS` | No | *(OS default)* | Optional comma-separated DNS nameserver IPs for pure-Java RFC 1035 DNS TXT organization domain verification (`warden.dns.nameservers`). |
| `WARDEN_DNS_TIMEOUT_MS` | No | `3000` | DNS TXT lookup timeout in milliseconds (`1`–`30000`, `warden.dns.timeout-ms`). |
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

*\*Improved from `v1.0.1` (`p50 3,716.16 ms` / `p95 10,696.61 ms` / `11.00%` errors / `342` Hikari timeouts / `204.3%` peak DB CPU) after fixing the `V40` generic-plan index bypass; `org_member_search` was re-measured on `v1.0.2` (`17.9%` peak DB CPU, `0` timeouts). All other scenarios were measured on `warden:local-v1.0.1` (unchanged code paths).*
*\*\*Per-request latency across the 5-step Authorization Code + PKCE flow; end-to-end 5-step flow `p95` was `677.63 ms`.*

> **Test conditions:** Windows 11 Pro host (`12` logical CPUs, `47.93 GB` RAM) sharing CPU with k6. Rate limits and attack protection / CAPTCHA were disabled strictly inside the isolated bench stack so single-IP k6 traffic was not throttled by `429`. All `100,000` SQL-seeded users share a real Argon2id password hash copied from one template user (full Argon2id verification still runs on every login). See [benchmarks/README.md](benchmarks/README.md) to reproduce.

## Reverse Proxy

Warden defaults to `server.forward-headers-strategy: none` (changed from `framework` in **v0.4.1**) so direct deployments cannot be spoofed via client-supplied `X-Forwarded-For` or `X-Forwarded-Host` headers.

> **Running behind a reverse proxy (Traefik, Nginx, or Caddy)?** Because `ClientIpResolver` relies exclusively on `getRemoteAddr()`, configure `SERVER_FORWARD_HEADERS_STRATEGY=framework` (with trusted internal proxies overwriting client `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-For` headers — never blindly appending untrusted headers) and set `WARDEN_PUBLIC_URL=https://auth.example.com`. Without this, OIDC `issuer` metadata, IP rate limiting, Suspicious IP Throttling, and IP allowlists/blocks will see the proxy IP instead of real client IPs. Note that `/admin/**`, `/actuator/**`, and `/error/**` are excluded from IP blocking.

For **Forward Auth** (`/realms/{realm}/outpost/auth`) across sibling subdomains (e.g. Warden at `auth.example.com` protecting `grafana.example.com`), configure Spring Boot's session cookie domain so browsers send the `SESSION` cookie to both Warden and protected hosts:

- `SERVER_SERVLET_SESSION_COOKIE_DOMAIN=.example.com`
- `SERVER_SERVLET_SESSION_COOKIE_SECURE=true` (recommended for HTTPS)
- `SERVER_SERVLET_SESSION_COOKIE_SAME_SITE=lax` (default; allows top-level post-login redirects)

For **mTLS client authentication** (`tls_client_auth` / `self_signed_tls_client_auth`), `WardenX509ClientCertificateAuthenticationProvider` reads exclusively from `jakarta.servlet.request.X509Certificate` and ignores spoofable proxy headers (`X-SSL-*`, `X-Forwarded-Client-Cert`), so client-certificate TLS termination must populate the servlet attribute directly. Note also that `WardenJwtAssertionReplayCache` (`private_key_jwt` `jti` replay cache) is single-node; multi-replica deployments should account for node-local replay tracking.

## Local Development

Prerequisites: Java 25, Node.js 22+, and Docker (for PostgreSQL and Testcontainers).

```bash
# 1. Build frontend assets (minified CSS + closed IIFE metrics bundle)
npm ci
npm run build

# 2. Start local PostgreSQL (compose.dev.yaml)
docker compose -f compose.dev.yaml up -d

# 3. Run the full test suite (902 tests / 134 suites, Testcontainers PostgreSQL + Spring AOT)
./gradlew test --console=plain

# 4. Run locally with dev profile (hot-reloaded JTE templates, seeded admin/admin123)
# Optionally set a persistent 32-byte Base64 WARDEN_SECURITY_MASTER_KEY via env var or .env.local
# (otherwise the dev profile generates an ephemeral in-memory key on each restart):
echo "WARDEN_SECURITY_MASTER_KEY=$(openssl rand -base64 32)" > .env.local
./gradlew bootRun --args='--spring.profiles.active=dev'

# 5. Build a local GraalVM Native Image container (1.295s startup, 0.017s Flyway V1-V41 validation / 0.564s fresh migration, 134.5 MiB idle RSS, 465 MB image on warden:local-v1.0.2)
# (WardenRuntimeHints registers precompiled JTE templates, WebAuthn, session serialization
#  including callback confirmation objects, client/API enums, BotDetectionProvider, and
#  EmailProviderType, Caffeine cache hints, Turnstile responses, and RealmConfigDocument /
#  ClientApiDtos / ResourceServerApiDtos / SmtpSettingsResponse / PutSmtpSettingsRequest binding hints)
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
