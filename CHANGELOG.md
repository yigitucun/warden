# Changelog

All notable changes to Warden are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.7.4] - 2027-01-02

Schema unchanged (`V1`–`V58`).

### Added
- **Expanded Categorized Webhook Event Catalog:** Expanded `WebhookEventCatalog` from 58 to 150 events grouped across 7 categories (`authentication`, `mfa`, `users`, `organizations`, `rolesGroups`, `clientsKeys`, `settingsSecurity`) in the Admin Console, keeping loop-prone webhook meta-events, realm creation/deletion, and high-volume/diagnostic noise excluded.
- **Audit Log UI Filters & CSV/JSON Export:** Added `actor`, `from`, and `to` (UTC) filtering with graceful inline validation in the Admin Console Audit Logs page, plus bounded CSV and JSON exports (`/admin/realms/{realm}/audit-logs/export`, max 10,000 rows, `X-Warden-Truncated` header, `no-store`, `nosniff`, RFC 4180 quoting with spreadsheet formula-injection neutralization).
- **Complete Realm Export/Import Coverage (`realmconfig`):** Added export/import support for `organization_domains` (always imported `PENDING` with `discoveryEnabled=false` and a fresh verification token), `realm_access_rules`, full `realm_attack_protection` (brute force, suspicious IP throttling, HIBP, bot detection, signup protection), customized `realm_email_templates` (raised codec string limit to 131,072 chars for 100 KiB HTML templates), and `realm_webhooks` (non-transactional DNS/SSRF validation via `WebhookService.prepareInput`, redacted secrets, startup `${WARDEN_IMPORT_SECRET_*}` support).
- **TOTP Recovery Code Regeneration & `.txt` Download:** Added self-service `POST /realms/{realm}/account/mfa/recovery-codes/regenerate` (with password verification when set, passwordless support, `recoveryCodesEnabled` guard, `MFA_RECOVERY_CODES_REGENERATED` audit event) and a strict-CSP-compliant `.txt` download button in the Account Portal.
- **OIDC `amr` Claim (RFC 8176):** Published `"amr"` in OIDC Discovery `claims_supported` and emitted ordered, deduplicated RFC 8176 `amr` arrays on ID Tokens (e.g., `["pwd"]`, `["pwd","otp","mfa"]`, `["pwd","kba","mfa"]`, `["hwk","user","mfa"]`), omitting `"mfa"` on trusted-device bypasses and never exposing `amr` on access tokens.
- **Documentation, Quickstarts, Community Files & Release Automation:** Removed stale `HELP.md` and pre-`v1.6.1` `docs/architecture-security-reliability-audit.md`; synced `README.md`, `CHANGELOG.md`, `SECURITY.md`, and `docs/observability-and-ha.md` to `v1.7.x` (including `pg_trgm` prerequisite and corrected `/oauth2/jwks` path); added 4 framework quickstarts under `docs/quickstarts/` (`nextjs-authjs`, `react-spa-pkce`, `spring-boot`, `admin-rest-api`), `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, GitHub Issue/PR templates, and automated GitHub Release creation in `.github/workflows/release.yml` (`d7529c9`).

### Security
- **Mandatory `private_key_jwt` `jti` Replay Protection:** Enforced mandatory `jti` claims on `private_key_jwt` client assertions with fail-closed replay protection.
- **Session-Bound OAuth2 Revocation:** Single- and multi-session revocation now revokes session-bound OAuth2 authorizations and refresh token history.
- **Password Reset Header Hardening:** Added `Referrer-Policy: no-referrer` and `Cache-Control: no-store` on `/reset-password`.
- **Registration Enumeration Parity:** Aligned registration code-only verification responses to prevent user enumeration.
- **MFA Policy Enforcement:** Enforced `ADMINS_ONLY` last-factor protection on Email MFA and delegated realm admins.
- **JIT Organization Membership Guard:** Restricted HRD + Enterprise SSO JIT organization membership to verified domains and newly created users only.

### Fixed
- **Forward Auth Cross-Subdomain & Nginx Support:** Fixed Forward Auth absolute cross-subdomain redirects using `WardenPublicUrl` and added the Nginx `auth_request` `?mode=401` + `error_page 401 = @warden_login` snippet.
- **Microsoft Entra ID & External `EdDSA` Verification:** Fixed Microsoft Entra ID multi-tenant issuer validation (`/common`, `/organizations`, `/consumers`) and external `EdDSA` OIDC ID token verification.
- **Chromium CSP `form-action` Allowance:** Added CSP `form-action` allowances on `/account`, `/account/identities/*/link`, `/login/discover`, and `/broker/*/login`.
- **OAuth2/OIDC SPA CORS:** Fixed `OPTIONS` preflight handling in Spring Security 7, enabled wildcard `*` CORS on public discovery/RFC 8414/JWKS endpoints, applied case-insensitive origin matching, and widened allowed SPA headers.
- **Remote Client JWKS Refresh Cooldown:** Added unknown-`kid` refresh with a 30-second cooldown for remote client JWKS endpoints.
- **Passwordless/SSO Account & MFA Flows:** Allowed passwordless/SSO-only users to set an initial password and disable MFA without `currentPassword`.
- **Admin MFA Reset & REST API Parity:** Admin Reset MFA now clears both TOTP and Email MFA, and the User REST API `mfaEnabled` field reflects all enrolled factors.
- **Delegated Admin Account Portal Link:** Displayed the `Admin Console` link in the Account Portal for delegated admins.
- **Client Org Prompt & Org Invite UI:** Wired `OAuth2Client.showOrgPrompt` for `BOTH` clients and removed the non-functional `connectionKeys` dropdown from the organization invite UI.
- **Device Flow Webhook & Audit Cleanup:** Fixed Device Flow entries in `WebhookEventCatalog` (`DEVICE_AUTHORIZATION_APPROVED`/`DENIED`) and removed dead `AuditAction` constants.
- **Webhook Deliveries Filtering:** Added SQL-level `webhookId`, `status`, and `limit` filtering on the webhook deliveries API.
- **Realm Import, Cache Listener & Retention:** Removed a duplicate permissions validation loop in `RealmImportService`, added `super-admin` to `PgCacheInvalidationListener.KNOWN_CACHE_NAMES`, and introduced round-robin batch scheduling in `DataRetentionService` to prevent `audit_logs` starvation.
- **Realm-Branded Error Pages & Studio Accessibility:** Applied realm branding (`V58` `theme.css`, `wb-auth-page`) to error pages without leaking `/admin` links on 429/403/503 responses, and fixed Branding Studio `aria-label`/`title` accessibility attributes.
- **False-Positive Default Bot Detection Export:** Fixed `RealmExportService` so untouched default realms omit `attackProtection` and `botDetection` blocks cleanly.

## [1.7.3] - 2027-01-01

Schema unchanged (`V1`–`V58`).

### Fixed
- **Tailwind v4 Auth Theme Isolation & Semantic Tokens:** Isolated Tailwind v4 auth theme styles and added semantic branding tokens (`15801f7`).
- **HTMX Session Expiry Redirect:** Returned `HX-Redirect` on session expiry so HTMX requests redirect cleanly instead of swapping login HTML into fragments (`15801f7`).

## [1.7.2] - 2027-01-01

Schema unchanged (`V1`–`V58`).

### Changed
- **Spring Modulith 2.1.3 & Zero-Cycle ArchUnit:** Eliminated remaining package cycles and adopted Spring Modulith 2.1.3 strict module boundaries with sealed internal packages and zero-cycle ArchUnit enforcement (`d00f8b4`, `42c5876`, `60b289c`, `ee86ad4`).
- **Distributed Per-Module `RuntimeHints`:** Moved AOT `RuntimeHints` into their owning modules and enforced zero-exception Modulith verification (`825a72e`).
- **Multi-Stage Distroless GraalVM 25 Container & CI:** Added a multi-stage Distroless GraalVM 25 native `Dockerfile`, Dockerfile checks, Dependabot, and a multi-arch (`linux/amd64` + `linux/arm64`) native release workflow with PostgreSQL 18 smoke tests (`e9f5417`, `3bf40d2`, `e527e5a`, `611b4ff`).

### Security
- **DOM Logo, OAuth2 Redirect & Stateless CSRF Hardening:** Hardened DOM logo rendering, OAuth2 redirects, and stateless CSRF filter chains (`1ee780b`).

## [1.7.1] - 2027-01-01

Schema unchanged (`V1`–`V58`).

### Fixed
- **Passkey MFA Removal, Audit Context & Code Hygiene:** Hardened passkey MFA removal, captured IP and User-Agent context in role audit events, and cleaned up internal code (`098425b`).

## [1.7.0] - 2027-01-01

Schema migration: `V58` (`V58__branding_theme_and_text_overrides.sql`, backward-compatible branding theme and text overrides for existing realms).

### Added
- **Universal Login & Branding Studio (`V58`):** Added the redesigned Branding Hub, full-screen 3-panel Visual Theme Studio, Text & Translations Studio, 10 self-hosted OFL fonts, the `--wb-*` theme CSS engine served at `/realms/{realm}/branding/theme.css`, Branding REST API endpoints, and `RealmConfigDocument` export/import support (`25aab70`, `9b8abc7`, `0ce774d`).

## [1.6.1] - 2026-12-31

Schema migration: `V57` (`V57__ha_schema_and_index_hardening.sql`, backward-compatible schema, constraint, and index hardening for existing realms).

### Security
- **HTTPS & SMTP SSRF Socket Pinning:** Hardened `PinnedAddressSslSocketFactory` and added `PinnedAddressSocketFactory` + `OutboundUrlValidator` to pin resolved public IP addresses at the socket layer across outbound HTTPS and SMTP/STARTTLS connections, preventing DNS rebinding and private-network SSRF bypasses.
- **Organization-Scoped SCIM Isolation & Unverified Email Guard:** Tightened org-scoped `ScimUserService` and `ScimGroupService` boundaries to prevent cross-organization user/group leakage and preserve multi-org memberships safely, while rejecting SCIM auto-linking/matching against unverified email addresses.
- **Unified User Lifecycle & Fail-Closed Session Revocation:** Introduced `UserLifecycleService` (`userlifecycle`) to centralize disable, delete, password-reset, and credential-change revocation across sessions, OAuth2 authorizations, trusted devices, and back-channel logout, and hardened `UserSessionRevocationFilter` to fail closed on revoked/missing session state.
- **Same-Factor MFA Prevention & Passwordless SSO-Only Enforcement:** Prevented reusing the same authentication factor across primary and second-factor steps (e.g., Passkey primary + WebAuthn 2FA, or Email OTP primary + Email OTP MFA) in `PendingMfaAuthentication` / `MfaLoginController`, and enforced organization SSO-only policies on passwordless email OTP and magic-link login flows.
- **Live Super Admin Verification & Immediate Revocation:** Updated `AdminAccessService` to verify `master` `ADMIN` status live against persisted role/group assignments with cache invalidation and immediate session revocation (`MasterAdminRoleRevokedEvent` / `MasterAdminSessionRevocationListener`) when super-admin privileges are removed.
- **Delegated Admin Import `realm.enabled` Restriction:** Prevented delegated `REALM_ADMIN` users from toggling `realm.enabled` during realm configuration imports (`RealmStatusChangeForbiddenException`).
- **SCIM & Auth Rate-Limit / IP-Block Coverage:** Unified endpoint matching in `ProtectedEndpointMatcher` so `RateLimitingFilter` and `IpBlockEnforcementFilter` consistently protect SCIM (`/realms/{realm}/scim/v2/**`), passwordless, passkey, MFA, and authentication endpoints.
- **Multi-Node PostgreSQL ALTCHA Replay Protection (`V57`):** Migrated ALTCHA challenge replay tracking from node-local memory to PostgreSQL (`altcha_consumed_challenges`) with atomic `INSERT ... ON CONFLICT` verification and retention cleanup.

### Fixed
- **Schema, Constraint & Index Hardening (`V57`):** Widened `SPRING_SESSION.PRINCIPAL_NAME` to `VARCHAR(255)` for SCIM usernames; enforced a single active JWK signing key per realm (`uq_jwk_keys_realm_single_active`); added `ON DELETE CASCADE` for `jwk_keys` and `oauth2_refresh_token_history` on realm deletion; enforced atomic single-`OPEN` deduplication on `security_alerts` (`uq_security_alerts_open_dedup`) for concurrent brute-force/alert recording; added missing hot-query, functional SCIM (`LOWER(...)`), retention, and child FK indexes; and dropped verified redundant prefix indexes.
- **Startup & JWK Multi-Node Advisory Locks:** Serialized `BootstrapAdminRunner`, `RealmStartupImportRunner`, and `JwkKeyService` initial key creation/rotation with PostgreSQL transaction advisory locks to eliminate multi-node startup races.
- **Outbox Lease Fencing & Graceful Shutdown:** Added lease-fenced completion/retry updates in `WebhookDeliveryService` and `BackChannelLogoutService` so stale workers cannot overwrite reclaimed deliveries, hardened `PollingLifecycleWorker` and `PgCacheInvalidationListener` shutdown/reconnect behavior, and expanded `DataRetentionService` cleanup to cover expired `altcha_consumed_challenges` and `email_mfa_challenges`.
- **N+1 Query Elimination:** Eliminated N+1 query patterns across SCIM group/user projections, organization/role/permission queries, realm export, and Admin REST API controllers via batched query repositories.

### Changed
- **Non-Transactional DNS, Argon2 & RSA Execution:** Moved blocking DNS/SSRF validation, Argon2id hashing, and RSA/EC/EdDSA key generation strictly outside database transactions across client, IDP, SMTP, organization domain, JWK, and realm import services to prevent HikariCP connection pool starvation.
- **Docker Secret & `application.yaml` Environment Parity:** Aligned `compose.yaml`, `.env.example`, and `application.yaml` environment variable bindings (verified by `ConfigEnvParityTest`) for consistent secret and HA configuration across container and native deployments.

## [1.6.0] - 2026-12-31

Schema migrations: `V56` (backward-compatible additions for existing realms).

### Added
- **SCIM 2.0 Provisioning — RFC 7643 / RFC 7644 (`V56`):**
  - **Core Schema & Bearer Auth (`V56`):** Added `scim_tokens` (256-bit `wscim_` bearer tokens stored strictly as lowercase SHA-256 hex digests, optional expiry, throttled `last_used_at` tracking, realm-wide or organization-scoped), realm-scoped `scim_external_id` columns and partial unique indexes on `users` and `groups`, stateless `ScimSecurityConfiguration` (`/realms/{realm}/scim/v2/**`), and `ON DELETE SET NULL (user_id)` on `oidc_backchannel_logout_deliveries` so hard-deleted users' Back-Channel Logout notifications still deliver.
  - **SCIM Discovery, `/Users` & `/Groups` Endpoints:** Implemented RFC 7643/7644 `application/scim+json` Discovery (`/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`) and full CRUD + `PATCH` lifecycle for `/Users` and `/Groups`, with a pure-Java allowlisted recursive-descent RFC 7644 filter parser (`eq`, `co`, `sw`, `pr`, `and`, `or`, `not`, `emails[...]` / `members[...]` value paths), zero-N+1 batch membership queries, and `excludedAttributes=members|groups` support.
  - **Okta & Microsoft Entra ID `PATCH` Compatibility:** Handled case-insensitive `op` (`Add`/`Replace`/`Remove`), Entra ID string booleans (`"True"`/`"False"`), path-less object and dotted-key patches, `emails[type eq "work"].value`, Okta `members[value eq "..."]` and Entra ID value-array group member removals, and graceful ignoring of unmapped optional attributes.
  - **Immediate Deprovisioning Kill-Switch & Org-Scoped Isolation:** Deactivating (`active: false`) or deleting a user immediately disables/deletes the account, revokes active HTTP sessions and OAuth2 authorizations/refresh tokens, revokes trusted MFA devices, enqueues OIDC Back-Channel Logout deliveries, and emits audit/webhook events. Organization-scoped tokens enforce zero cross-org enumeration and multi-org safe delete semantics (preserving users/groups still active in other organizations).
  - **Admin Console UI, Admin REST API & Operator Docs:** Added `/api/v1/realms/{realm}/scim/tokens` (`GET`, `GET /{tokenId}`, `POST`, `DELETE /{tokenId}` with idempotent revoke by default and optional `?permanent=true` two-step permanent deletion of `REVOKED`/`EXPIRED` tokens returning `409 Conflict` for `ACTIVE` tokens, plus OpenAPI docs & `WardenRuntimeHints`), **Directory → SCIM Provisioning** (`/admin/realms/{realm}/scim`) with copyable Base URL, one-time PRG token reveal banner, scope/expiration creation modal, two-step **Revoke → Delete** token cleanup (`POST /tokens/{tokenId}/delete`) with Basecoat confirmation dialogs, delegated-admin `REALM_VIEWER` guard, Organization detail shortcut with active token count, full EN/TR i18n (`SCIM_TOKEN_CREATED` / `SCIM_TOKEN_REVOKED` / `SCIM_TOKEN_DELETED`), and [SCIM 2.0 Provisioning Guide](docs/scim-provisioning.md).

### Changed
- **Docker Compose Optional `.env` Loading:** Configured `compose.yaml` to load `.env` with `required: false` so local `.env` files are picked up automatically without breaking environments that inject variables externally.

## [1.5.0] - 2026-12-31

Schema migrations: `V53`–`V55` (backward-compatible defaults for existing realms).

### Added
- **Home Realm Discovery — Identifier-First Login & Org SSO Routing (`V54`):** Per-realm `home_realm_discovery_enabled` toggle (Admin Console Self-Service settings, `PATCH /api/v1/realms/{realm}`, and `RealmConfigDocument` export/import), two-step identifier-first login (`GET /realms/{realm}/login`, `POST /realms/{realm}/login/discover`, `POST /realms/{realm}/login/discover/reset`), partial lowercase verified-domain index (`idx_org_domains_realm_lower_domain_verified`), policy-intersected `DIRECT_SSO_REDIRECT` / `ORGANIZATION_CHOOSER` / `LOCAL_CREDENTIALS` routing with `login_hint` handoff, anti-enumeration fallback, and `HOME_REALM_DISCOVERY_ROUTED` audit events.
- **Zero-Downtime Master Key Rotation Keyring:** Active key ID (`WARDEN_SECURITY_MASTER_KEY_ID`, default `k1`), read-only previous keyring (`WARDEN_SECURITY_PREVIOUS_MASTER_KEYS` / `WARDEN_SECURITY_PREVIOUS_MASTER_KEYS_FILE`), `v2:<keyId>:` AES-256-GCM envelopes with immutable AAD binding (`EncryptionContext`) across all 7 encrypted tables (`jwk_keys`, `realm_smtp_settings`, `user_totp_credentials`, `realm_identity_providers`, `realm_webhooks`, `realm_attack_protection`, `oauth2_authorizations`), seamless legacy `v1:` decryption, keyring-aware HMAC-SHA256 subkey verification (`AltchaService`, `PasswordlessAuthService`), and opt-in idempotent startup batch re-encryption (`WARDEN_SECURITY_MASTER_KEY_REENCRYPT_ON_STARTUP=true`) using keyset pagination, `FOR UPDATE SKIP LOCKED`, and atomic ciphertext CAS.
- **Multi-Node PostgreSQL `private_key_jwt` JTI Replay Protection (`V55`):** Replaced single-node Caffeine JTI replay tracking in `WardenJwtAssertionReplayCache` with an atomic PostgreSQL upsert (`INSERT ... ON CONFLICT (realm_id, client_id, jti_hash) DO UPDATE ... WHERE expires_at <= :now`) backed by `oauth2_client_assertion_jtis` (64-char SHA-256 hex digest only, bounded `expires_at` TTL, short-circuited after standard JWT validation) and batched expired-row cleanup in `DataRetentionService`.
- **Production IAM Observability:** Added low-cardinality Micrometer metrics for the Argon2 bulkhead (`warden.argon2.*`), PostgreSQL `LISTEN/NOTIFY` listener (`warden.cache.pg_listener.*`), core Caffeine caches (`warden.realm.*`, `warden.oauth2_client.*`, `warden.jwk.*`), webhook & back-channel logout outboxes (`warden.outbox.*`), rate limiter (`warden.ratelimit.requests`), and OAuth2/OIDC JWT signing (`warden.oauth2.token.signed`), plus liveness/readiness-isolated `PgCacheInvalidationHealthIndicator`.
- **Operator Runbooks (`docs/`):** Added production guides for [Master Key Rotation](docs/master-key-rotation.md), [Observability & Multi-Node HA](docs/observability-and-ha.md), and [Home Realm Discovery](docs/home-realm-discovery.md).

### Changed
- **Admin Console Sidebar Redesign:** Reorganized Admin Console navigation into 5 balanced collapsible groups (`Directory`, `Applications`, `Security`, `Monitoring`, `Configuration`) with server-side active group auto-expansion, `localStorage` collapse-state persistence, automatic empty-group hiding for delegated admins (`REALM_ADMIN` / `REALM_VIEWER`), and full EN/TR localization.
- **Multi-Node HA Hardening (`V53`):** Upgraded `PgCacheInvalidationListener` with 30-second JDBC `isValid` heartbeats, explicit socket timeouts, and automatic local cache flush on reconnect; extracted `PollingLifecycleWorker` (`CountDownLatch`-based graceful `SmartLifecycle` shutdown) for webhook, back-channel logout, and retention workers; added poison-pill `attempt_count` exhaustion guards to outbox claim queries; and added `V53` retention and outbox pagination indexes (`idx_utd_revoked_at`, `idx_webhook_deliveries_pending_created_at`, `idx_oidc_bcl_deliveries_realm_created_id`).
- **Build, Architecture & Native Image Optimization:** Made the GraalVM Native Gradle plugin conditional (`-Pnative=true` or native/AOT/image tasks) and added `-Os` native binary optimization (`BP_NATIVE_IMAGE_BUILD_ARGUMENTS`); added deterministic SCC-based ArchUnit guardrails (`WardenArchitectureTest`) freezing remaining module cycle edges (32 → 16 direct cycles); decomposed `AccountController`, `AdminOrganizationController`, and `UserInvitationService` into cohesive collaborators; tightened precompiled JTE reflection hints in `WardenRuntimeHints` (412 → 188 registered JTE classes, `INVOKE_DECLARED_METHODS` only); and suppressed the intentional `InitializeUserDetailsBeanManagerConfigurer` startup `WARN` in `application.yaml`.

### Security
- **Tenant `realm_id` SQL Hardening:** Scoped `SecurityAlertRepository.bumpOccurrence`, `UserSessionQueryRepository.touchIfStale`, and `DelegatedRealmAdminRepository.deleteByTargetRealmIdAndId` explicitly by `realm_id` / `target_realm_id`, and enforced tenant-scoped `CrudRepository` usage via ArchUnit.

### Fixed
- **Spring Security 7 OIDC `FactorGrantedAuthority` `authenticationTime`:** Attached `FactorGrantedAuthority.AUTHORIZATION_CODE_AUTHORITY` with explicit `issuedAt(now)` in `LoginCompletionService` so brokered/federated and passwordless logins populate `authenticationTime` cleanly for Spring Security 7 OIDC flows.

## [1.4.0] - 2026-12-30

Schema migrations: `V50`–`V52` (backward-compatible defaults for existing realms).

### Added
- **Account Linking (`V50`):** Realm-scoped `account_linking_mode` (`MANUAL_ONLY` / `VERIFIED_EMAIL_AUTO`) and `allow_self_service_account_linking`, CSRF-protected session-bound `LINK` flow, anti-takeover conflict guards, `SELECT ... FOR UPDATE` anti-lockout protection for a user's last sign-in method, Account Portal Connected Accounts, Admin UI, User REST API (`/identities`), and Realm Export/Import support.
- **OAuth2 Device Authorization Grant — RFC 8628 (`V51`):** Multi-realm `/oauth2/device_authorization` and `/oauth2/device_verification` for public (`NONE`) and confidential clients, OIDC Discovery and Authorization Server metadata publication (`device_authorization_endpoint`, `urn:ietf:params:oauth:grant-type:device_code`), unambiguous `XXXX-XXXX` user codes, RFC 8628 §5.4 anti-phishing explicit `POST` approval (never auto-approved on `GET`), multi-node `SELECT ... FOR UPDATE` `slow_down` backoff, `access_denied` / `expired_token` / single-use replay guards, rate limiting, and full integration with `RS256`/`ES256`/`EdDSA`, `V47` Claim Templates, `V48` Permissions, and `V42` Refresh Tokens.
- **Hash-Preserving Bulk User Import & Lazy Argon2id Upgrade (`V52`):** Synchronous bounded JSON and RFC 4180 CSV import (max 1,000 users / 5 MB), `dryRun` preview, `SKIP`/`FAIL`/`UPSERT` conflict modes, strict anti-DoS hash validation (`Argon2id`, `BCrypt` `$2a$`/`$2b$`/`$2y$` cost `4..14`, `PBKDF2-SHA256`/`PBKDF2-SHA512` `10,000..1,000,000` iterations — plaintext and weak hashes rejected), non-transactional lazy Argon2id upgrade on first successful sign-in via atomic SQL CAS (`credentials.secret_hash`), `V45` Password History compatibility, zero raw hash / `private_metadata` leakage, Admin UI (`/admin/realms/{realm}/users/import`), and REST API (`POST /api/v1/realms/{realm}/users/import`).

## [1.3.0] - 2026-12-30

Schema migrations: `V46`–`V49` (backward-compatible defaults for existing realms).

### Added
- **OIDC Back-Channel Logout 1.0 (`V46`):** Opaque `oidc_sid`, `logout+jwt` signing (`RS256` / `ES256` / `EdDSA`), transactional outbox (`oidc_backchannel_logout_deliveries`) with `FOR UPDATE SKIP LOCKED` worker claiming, retry backoff, retention cleanup, and SSRF-safe pinned delivery.
- **Custom User Metadata & Declarative Claim Templates (`V47`):** Realm-scoped `public_metadata` and `private_metadata` (`JSONB`, 16 KB / 5-level nesting guard, strict duplicate-key detection) plus zero-script per-client claim mapping (`ClaimTemplateRule`) with 20 reserved JWT claims protected.
- **Fine-Grained `Role → Permission` RBAC (`V48`):** Realm-scoped permissions (`billing:write`, etc.), direct and group-inherited effective permission resolution, conditional Access Token `"permissions"` emission (excluded from ID Tokens by default), and `USER_PERMISSIONS` claim template source.
- **Delegated Realm Admin (`V49`):** `REALM_ADMIN` and `REALM_VIEWER` scoping for `master` realm operators, strict privilege-escalation and cross-realm import guards, `REALM_VIEWER` read-only / export / `private_metadata` protection, immediate revocation enforcement, and `ADMINS_ONLY` MFA enforcement for delegated admins.

### Changed
- **Codebase & CI Hardening:** Split `OAuth2ClientService`, `AdminClientController`, and `AdminUserController` into cohesive collaborators; added deterministic test-profile DNS resolution for save-time SSRF validation.

### Fixed
- **OpenID Conformance Suite Hardening:** Verified locally against the OpenID Foundation Conformance Suite (`release-v5.3.6`: `oidcc-config` `1/1`, `oidcc-backchannel-rp-initiated-logout` `2/2`, zero Category A spec failures across `oidcc-basic` and `oidcc-rp-initiated-logout`). Added `prompt=none`, `prompt=login`, `max_age` re-authentication without loops, explicit `request` / `request_uri` rejection (`request_not_supported` / `request_uri_not_supported`), RFC 6749 missing `response_type` redirect, realm-aware default logout redirect, and UserInfo `POST` body token support.

## [1.2.0] - 2026-12-29

Schema migrations: `V42`–`V45` (backward-compatible defaults for existing realms).

### Added
- **Refresh Token Reuse Detection (`V42`):** Tracks rotated refresh tokens in `oauth2_refresh_token_history` (SHA-256 hash only) and revokes the full authorization family upon reuse detection (`REFRESH_TOKEN_REUSE_DETECTED`).
- **`ES256` & `EdDSA` (`Ed25519`) Signing Keys:** Admin Console key rotation and REST API (`/api/v1/realms/{realm}/keys`) now support `RS256`, `ES256`, and `EdDSA` (`OKP` / `Ed25519` JWKS publication without private `d`).
- **Access Mode, Waitlist, Allowlist/Blocklist & Signup Abuse Protection (`V43`):**
  - Per-realm `access_mode` (`OPEN`, `INVITE_ONLY`, `WAITLIST`), `allowlist_enabled`, and `realm_access_rules` (`EMAIL` / `DOMAIN`, `ALLOW` / `BLOCK`).
  - Public waitlist submission (`/realms/{realm}/waitlist`), Admin Console approval/rejection/deletion, and Admin REST API (`/api/v1/realms/{realm}/waitlist`, `/access-rules`, `/signup-protection`).
  - Bundled offline disposable email domain list (`security/disposable-email-domains.txt`) and optional `+tag` email alias blocking (`EmailIdentifierNormalizer`).
- **Passwordless Email OTP, Magic Link & Email Verification Modes (`V44`):**
  - Optional per-realm email OTP and single-use Magic Link login (`/realms/{realm}/login/email`, `/realms/{realm}/login/magic`) backed by `passwordless_login_challenges` with link-scanner-safe `GET` confirm + `POST` consume semantics.
  - Configurable email verification modes (`link`, `code`, or both) with `/realms/{realm}/verify-email/code`.
  - Factory email templates for `PASSWORDLESS_EMAIL_OTP`, `PASSWORDLESS_MAGIC_LINK`, and `EMAIL_VERIFICATION_CODE`, plus retention cleanup for expired/consumed challenges.
- **Trusted Devices (`V45`):**
  - Opt-in `"Trust this device for N days"` checkbox during MFA verification (`1`–`90` days, default `30`, disabled by default).
  - 256-bit `SecureRandom` token stored only as SHA-256 hex digest in `user_trusted_devices` with realm-scoped `HttpOnly; SameSite=Lax; Path=/realms/{realm}` cookie (`warden_td_<realm>`).
  - Automatic revocation on password change, password reset, admin MFA reset, or revoking all sessions; invalid/wrong-user/wrong-realm cookies are immediately cleared.
  - Management UI in Account Portal (`Sessions`) and Admin Console (`User Detail > Sessions`), plus retention cleanup in `DataRetentionService`.
- **Conditional MFA & WebAuthn 2FA (`V45`):**
  - Extended `MfaPolicy` with `ADMINS_ONLY` (`NEVER`, `ADMINS_ONLY`, `ALWAYS`) evaluated centrally in `Realm.isMfaRequiredForRoles(...)`.
  - Reusable Passkeys / security keys as a second factor on `/realms/{realm}/login/mfa` (`/webauthn/options`, `/webauthn/verify`) with dedicated session challenge key and atomic `signCount` verification.
  - Per-realm toggles for `totp_mfa_enabled`, `recovery_codes_enabled` (requires TOTP), `webauthn_mfa_enabled` (requires Passkeys), and inline dependency notices in Admin Console MFA settings.
- **Password History (`V45`):**
  - Per-realm `password_history_count` (`0`–`12`, default `0` = disabled) stored in `user_password_history` and capped at `12` to bound worst-case Argon2 verification checks outside DB transactions.
  - Rejects reusing the current or last `N` passwords on self-service password change and forgot-password reset (`422`); admin resets allow override while archiving history and revoking trusted devices.
- **API, Export/Import & Native Hints:** All new `V42`–`V45` settings exposed through Realm REST API, `RealmConfigDocument` export/import, EN/TR i18n bundles, and `WardenRuntimeHints`.

## [1.1.1] - 2026

Schema unchanged (`V1`–`V41`).

### Changed
- Moved the `⌘K` / `Ctrl K` command palette trigger into the sidebar above `Overview` and restored the `Realms` link under `Organizations`.
- Unified table card/toolbar/footer layouts and all Danger Zone panels (`border-destructive/50 bg-card`, `sm:items-center`) and `hx-confirm` dialog titles/labels across Admin Console.

### Fixed
- DOM-based `detectInvalidTab()` in `branding-preview.js` (Turkish validation tab focus).
- Replaced inline `style=` progress bars with semantic `<progress class="warden-progress">`.
- Eliminated `1440×900` right-edge clipping on `Users`, `Invitations`, and `Alert History`, and aligned Security Center filter `<select>` heights to `32px`.
- Localized Turkish chart/header months and `Credential stuffing` / `Password` / `Passkey` labels deterministically for GraalVM Native Image.
- Removed nested dashed `.empty` borders inside Passkeys cards, added `data-variant="destructive"` to webhook delete menu items, replaced raw palette classes with semantic tokens, removed empty `src=""` preview `<img>` attributes, fixed `Email Templates` breadcrumb parent (`Settings`), and routed non-admin/unauthenticated 404s away from `/admin`.

## [1.1.0] - 2026

Schema unchanged (`V1`–`V41`).

### Added
- Basecoat `command` palette (`⌘K` / `Ctrl K`) with client-side `Jump to` and realm-scoped HTMX live search across Users, Clients, and Organizations (`GET /admin/command/search`).
- Compact monochrome Admin Console header with searchable Realm Switcher popover, `+` Quick Create menu, `?` Discovery & JWKS popover with copy buttons, and `dropdown-menu` Avatar (Account, Language, Theme, Sign out).

### Changed
- Simplified sidebar by moving the realm selector and profile block into the header while preserving all 22 routes across collapsible `Directory` and `Settings` groups.
- Cleaned up Account Portal header to show only `← Admin Console` (for admins) and moved `Sign out` (`POST` + CSRF + `hx-boost="false"`) into a bottom `Session` row in profile settings.
- Aligned `Disable client` and `Delete API` Danger Zone headings to `text-destructive`.

## [1.0.3] - 2026

Schema unchanged (`V1`–`V41`).

### Fixed
- Escaped non-ASCII UTF-16 code units as lowercase `\uXXXX` in `WardenToastHeaders` so Tomcat 11 never drops localized `HX-Trigger` toast headers (e.g., Turkish `ş`/`ı`/`ğ`/`İ`/`Ğ`/`Ş`).

## [1.0.2] - 2026

Schema unchanged (`V1`–`V41`).

### Added
- Reproducible 100k-user `k6 v2.4.0` benchmark suite (`benchmarks/`) with committed JSON summaries.

### Fixed
- Fixed `V40` prefix index bypass in `OrganizationQueryRepository.findMemberCandidates` using `text_pattern_ops` range predicates (`~>=~` / `~<~`) and `COLLATE "C"` ordering; at `50 RPS`, `org_member_search` dropped from `p95 10.69s` / `11%` errors to `p95 8.61 ms` / `0%` errors and DB CPU fell from `204.3%` to `17.9%`.

## [1.0.1] - 2026

Schema migration: `V41`.

### Added
- SHA-256 hash-indexed (`*_hash`, `VARCHAR(64)`) and AES-256-GCM encrypted (`v1:` prefix) storage for `oauth2_authorizations` token, code, and state values (`V41`), resolving PostgreSQL's `2,704`-byte B-Tree index limit on large RS256 JWTs.
- Scoped `email`/`email_verified` and `profile` OIDC claims and per-realm `sub_format` (`UUID` default for new realms; `USERNAME` for migrated realms; M2M keeps `sub = client_id`).

### Security
- Cross-realm OAuth2/device-verification isolation (`RealmPrincipalEnforcementFilter`).
- Disabled `${ENV_VAR}` expansion in HTTP/UI realm imports; startup file imports allowlisted to `WARDEN_IMPORT_SECRET_*`.
- Strict Admin API `aud: ["warden:admin-api"]`, reserved `warden:` scope prefix, and dedicated `admin_api` rate-limit bucket.
- Wired `IpBlockEnforcementFilter`, `UserSessionRevocationFilter`, and `MfaEnforcementFilter` onto OAuth2 and Admin API chains.
- External OIDC `id_token` JWS signature/`iss`/`aud`/`exp`/`nonce`/`sub` verification and DNS-rebinding-safe pinned outbound HTTP client (`WARDEN_IDP_ALLOW_INSECURE_TARGETS=false`).
- Non-transactional Argon2/SMTP I/O in invitations & Email MFA, existing-user org invite brute-force lockout protection, link-scanner-safe `GET` confirm + `POST` consume `/realms/{realm}/verify-email`, and scoped `form-action` CSP preserving `script-src 'self'`.

### Fixed
- Account Portal header `Sign out`, `hx-boost="false"` on realm export downloads, `passkeys.js` `wardenOpenConfirmDialog` call, deduplicated `[data-auto-submit]` handler, dynamic `<html lang>` + EN/TR header locale switcher, `hx-boost` `<meta name="_csrf">` sync, `admin.js` `CustomEvent('warden:load')`, `"Signing in to <Org>"` banner placeholder, and mobile `390×844` `Toggle theme` button.

## [1.0.0] - 2026

Schema migrations: `V39`–`V40`.

### Added
- Full B2B Organizations (`/admin/realms/{realm}/organizations`): basic info, branding with live preview, metadata (up to 25 entries), members (`LIMIT 25` + `V40` prefix search), linked groups, org-scoped roles, invitations, connections, applications (`Block`/`Allow Third-Party Access` + per-app access), DNS TXT verified domains with Organization Discovery, and M2M access (explicit or Any-Org).
- Client `Login Experience` (`INDIVIDUALS`, `BUSINESS_USERS`, `BOTH` + `showOrgPrompt`), `/oauth2/authorize?organization=...`, and `org_id`/`org_name`/`org_roles` JWT & ID Token claims.
- Auth0-style reorganized Admin navigation, `/api/v1/realms/{realm}/organizations/**`, `RealmConfigDocument` export/import support, and 27 `ORGANIZATION_*` / `ANY_ORGANIZATION_M2M_ACCESS_UPDATED` audit actions.
- Pure-Java RFC 1035 DNS TXT resolver (`NativeDnsTxtResolver`), static Spring Security 7 Jackson 3 module registration in `WardenOAuth2AuthorizationService`, and GraalVM reachability metadata.

## [0.9.0] - 2026

Schema migration: `V38`.

### Added
- User Invitations (`USER_INVITATION`) with Admin UI (single + batch up to 5), REST API (`/api/v1/realms/{realm}/invitations`), and link-scanner-safe public accept flow.
- Email MFA factor (`4`–`10` digit OTP, `5`–`60` min lifetime), `Multi-factor Auth` overview with `Never` / `Always` policy Choice cards, and admin self-lockout guard.
- Stateless `GET /.well-known/apple-app-site-association` and `GET /.well-known/assetlinks.json` endpoints completing `V37`.
- `RealmConfigDocument` export/import support for Email MFA and `mfaPolicy`, plus 11 new `AuditAction` events.

### Fixed
- Fixed swapped `ParsedFromAddress` arguments in `RoutingEmailSender`, registered Jakarta Mail / Activation SPI hints for native images, hardened unauthenticated plain SMTP, and added secret-redacted delivery error logging.

## [0.8.3] - 2026

Schema unchanged (`V1`–`V37`).

### Changed
- Switched Basecoat theme from `vega` to `nova` across dialogs (`.dialog` tinted footer), destructive confirmations (`.alert-dialog[role="alertdialog"]`), Choice cards (`label > .field`), `Add Identity Provider` cards, and `statusBadge.jte`.
- Reshaped Client detail header, replaced manual `Client ID` input in Create Client modal with server-side `SecureRandom` 32-char Base62 generation, added local inline SVG icons for Bot Detection, and added `I18nMessageKeysTest` guarding EN/TR parity.

### Fixed
- Added missing `admin.users.danger.confirm`, `admin.clients.danger.confirm`, and `admin.idp.danger.confirm` EN/TR keys and removed a leftover hidden `value="false"` input in `blockedIps.jte`.

## [0.8.2] - 2026

Schema migration: `V37`.

### Added
- Auth0-style `+ Create client` modal with `Third-party application` switch, app type picker (`Native`, `SPA`, `Regular Web`, `M2M`, `Generic`), one-time flash secret reveal, and fail-closed draft `authorization_code` handling.
- Native Application IDs (`ios_team_id`, `ios_bundle_id`, `android_package_name`, `android_sha256_fingerprints`) on `oauth2_clients` (`V37`).
- Categorized client `Connections` (`Database`, `Passwordless`, `Social`, `Enterprise`) and Danger Zone polish.

## [0.8.1] - 2026

Schema migrations: `V35`–`V36`.

### Added
- Multi-provider Bot Detection (`Cloudflare Turnstile`, self-hosted `ALTCHA`, `Google reCAPTCHA v2`, `hCaptcha`) with per-provider dynamic CSP widening.
- Zero-SDK HTTP email provider transports for `Resend`, `SendGrid`, and `Mailgun` plus `Amazon SES (SMTP)` and `Custom SMTP`.
- Unified semantic status badges (`tag/statusBadge.jte`), collapsible sidebar groups with `localStorage` persistence, and unified `/admin/realms/{realm}/email` navigation.

[Unreleased]: https://github.com/yigitucun/warden/compare/v1.7.4...HEAD
[1.7.4]: https://github.com/yigitucun/warden/compare/v1.7.3...v1.7.4
[1.7.3]: https://github.com/yigitucun/warden/compare/v1.7.2...v1.7.3
[1.7.2]: https://github.com/yigitucun/warden/compare/v1.7.1...v1.7.2
[1.7.1]: https://github.com/yigitucun/warden/compare/v1.7.0...v1.7.1
[1.7.0]: https://github.com/yigitucun/warden/compare/v1.6.1...v1.7.0
[1.6.1]: https://github.com/yigitucun/warden/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/yigitucun/warden/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/yigitucun/warden/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/yigitucun/warden/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/yigitucun/warden/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/yigitucun/warden/compare/v1.1.1...v1.2.0
[1.1.1]: https://github.com/yigitucun/warden/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/yigitucun/warden/compare/v1.0.3...v1.1.0
[1.0.3]: https://github.com/yigitucun/warden/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/yigitucun/warden/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/yigitucun/warden/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/yigitucun/warden/compare/v0.9.0...v1.0.0
[0.9.0]: https://github.com/yigitucun/warden/compare/v0.8.3...v0.9.0
[0.8.3]: https://github.com/yigitucun/warden/compare/v0.8.2...v0.8.3
[0.8.2]: https://github.com/yigitucun/warden/compare/v0.8.1...v0.8.2
[0.8.1]: https://github.com/yigitucun/warden/compare/v0.8.0...v0.8.1
