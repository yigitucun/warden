# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.7.x   | Yes       |
| 1.6.x   | Yes       |
| 1.5.x   | Yes       |

Includes **`1.0.1`** security hardening (see dedicated section below) and **`1.0.0`** security controls for **Cross-Org & Cross-Realm Isolation** (org-scoped custom roles isolated from realm roles, HTTP `422` guard against realm-disabled connections), pure-Java RFC 1035 **DNS TXT Domain Verification & Squatting Protection**, proof-based **Safe Org Invitations** for existing accounts, theme-scoped **Branding** validation, strict **M2M Org Authorization**, and **Native OAuth2 Serialization Integrity** — building on **`0.9.0`** security controls for single-use SHA-256-hashed **User Invitations**, salted constant-time **Email MFA OTPs**, mandatory realm **MFA Policy (`ALWAYS`)** enforcement (blocking `uv=false` passkey bypass with admin self-lockout guard), redacted **Email Delivery** failure logging and unauthenticated plain SMTP hardening, and enabled-only **`.well-known` App Links**, **`0.8.3`** server-side `SecureRandom` 32-char Base62 `client_id` generation (bounded collision retry; explicit ID still accepted via API/import), local inline SVG icons for Bot Detection (zero external CDN assets), and `blockedIps.jte` hidden-input cleanup alongside native `alert-dialog` non-backdrop confirmation hardening, **`0.8.2`** draft `authorization_code` fail-closed handling, server-side `Third-party` consent enforcement, one-time flash secret handling, `ClientApplicationIdsValidator` validation, and **`0.8.1`** multi-provider bot detection (`ALTCHA`, `reCAPTCHA v2`, `hCaptcha` alongside `Cloudflare Turnstile`) and allowlisted email HTTP API transports (`Resend`, `SendGrid`, `Mailgun`).

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, discussions, or pull requests.

Instead, report vulnerabilities privately via one of the following channels:

1. **GitHub Private Vulnerability Reporting** — use the **Security** tab of this repository and click **Report a vulnerability**.
2. If private vulnerability reporting is unavailable, open a minimal placeholder issue asking for a private contact channel without disclosing any technical details, exploit steps, or affected credentials.

When submitting a report, please include:
- A concise description of the vulnerability and its potential impact.
- Steps to reproduce (or a proof of concept).
- Affected version(s) and relevant configuration details (e.g., realm settings, OAuth2/OIDC flow, MFA configuration).

## Response Process

- We aim to acknowledge receipt of a report within **72 hours**.
- Once confirmed, we will work on a fix and coordinate disclosure before publishing a patched release.
- Please allow reasonable time to investigate and remediate before public disclosure.

## Security Defaults & Deployment Checklist

- Always generate a unique 32-byte Base64 `WARDEN_SECURITY_MASTER_KEY` (`openssl rand -base64 32`) — or mount it via `WARDEN_SECURITY_MASTER_KEY_FILE` — to protect JWKS private keys, TOTP secrets, SMTP passwords, email provider API keys, IdP client secrets, bot detection secrets, and derived ALTCHA HMAC subkeys, and keep it out of version control.
- When using self-hosted **ALTCHA** bot detection, serve authentication pages over **`HTTPS`** (or `http://localhost` during local development) because `/js/warden-altcha.js` relies on `window.crypto.subtle`. Since **`V57`**, ALTCHA replay tracking is enforced across all nodes in PostgreSQL (`altcha_consumed_challenges`) via atomic `INSERT ... ON CONFLICT` verification and retention cleanup, while `CaffeineRateLimiter` and `CaffeineSuspiciousIpTracker` remain node-local (reverse-proxy/ingress rate limiting is recommended in multi-replica deployments).
- Configure `WARDEN_PUBLIC_URL` to your canonical public HTTPS URL (e.g. `https://auth.example.com`) so password reset and email verification links never rely on request headers.
- Run Warden behind TLS in production (reverse proxy or ingress terminating HTTPS). `ClientIpResolver` relies solely on `getRemoteAddr()`, so behind Traefik, Nginx, or Caddy you must set `SERVER_FORWARD_HEADERS_STRATEGY=framework` **only** when your trusted proxy strictly overwrites client `X-Forwarded-For`, `X-Forwarded-Host`, and `X-Forwarded-Proto` headers; otherwise IP rate limiting, Suspicious IP Throttling, and IP allowlists/blocks will evaluate the proxy IP instead of real client IPs. Note that `/admin/**`, `/actuator/**`, and `/error/**` are excluded from IP blocking.
- Keep `/actuator/prometheus` disabled (`WARDEN_METRICS_PROMETHEUS_ACCESS=none`) or blocked from public access at your reverse proxy.
- Use strong, unique PostgreSQL credentials (`WARDEN_DB_PASSWORD`).
- Do not enable the `dev` Spring profile in production (`DevDataSeeder` seeds default local credentials only under `dev`).
- Keep `WARDEN_HEALTH_SHOW_DETAILS=never` in public-facing deployments.
- In multi-replica deployments, enforce rate limiting at your reverse proxy or ingress in addition to Warden's node-local in-memory rate limiter.
- For mTLS client authentication (`tls_client_auth` / `self_signed_tls_client_auth`), `WardenX509ClientCertificateAuthenticationProvider` reads only `jakarta.servlet.request.X509Certificate` (spoofable headers are ignored), so TLS termination must populate the servlet attribute directly. For `private_key_jwt` (`V55`), `WardenJwtAssertionReplayCache` enforces multi-node `jti` replay protection atomically in PostgreSQL (`oauth2_client_assertion_jtis`).

## Security Hardening Controls

### Password & OAuth2 Client Secret Hashing

- **User passwords & caller-supplied secrets:** Hashed with Argon2id (`{argon2}` via `Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()`).
- **Server-generated OAuth2 client secrets:** High-entropy 256-bit CSPRNG client secrets generated by Warden on client creation or secret rotation are hashed with constant-time SHA-256 (`{sha256}` via `Sha256SecretPasswordEncoder`) to avoid CPU saturation on token endpoints. Caller- or import-supplied client secrets continue to use Argon2id.
- **Backward compatibility:** Legacy unprefixed `$argon2id$` hashes created prior to `v0.6.0` remain verifiable through the default `DelegatingPasswordEncoder` fallback without triggering automatic re-encoding.

### Overload & Denial-of-Service Protection

- **Argon2 concurrency bulkhead:** `Argon2Bulkhead` bounds concurrent Argon2 hash/verify operations with a fair semaphore (`WARDEN_ARGON2_MAX_CONCURRENCY`, defaulting to available CPU cores; `WARDEN_ARGON2_ACQUIRE_TIMEOUT_MS`, default `2000` ms). Under saturation, `PasswordHashingOverloadFilter` fails fast with HTTP `503 Service Unavailable`, a `Retry-After` header, and full security headers (returning OAuth2 `temporarily_unavailable` JSON on token/introspect/revoke/device endpoints, RFC 7807 `application/problem+json` on `/api/**`, or a localized HTML error page for browsers).
- **Per-bucket IP rate limiting:** `CaffeineRateLimiter` maintains separate bounded Caffeine caches for the `auth`, `token`, and `admin_api` buckets. `WARDEN_RATE_LIMIT_MAX_ENTRIES` (default `100000`) is enforced **per bucket**, bounding worst-case memory to `3 * max-entries` tracked IPs per node.
- **Outbound HTTP caps & Slowloris defense:** External HTTP clients disable redirects (`HttpClient.Redirect.NEVER`) and enforce hard post-header body-read deadlines (`10s` via a daemon timeout scheduler that closes slow streams) in addition to connect/request timeouts and response size caps:
  - **External OAuth2/OIDC IdP client (`HttpExternalOAuthClient`):** `10s` connect, `10s` request, and `10s` body-read timeouts with a `1 MiB` (`1,048,576` bytes) response cap enforced on both `Content-Length` and streamed bytes.
  - **Outbound webhooks (`WebhookHttpClient`):** `5s` connect, `10s` request, and `10s` body-read timeouts with a `4 KiB` (`4,096` bytes) response cap (error snippets truncated to 500 characters) and pre-request URL scheme and DNS SSRF re-validation.

### Attack Protection & Security Center

- **Bot Detection (Multi-Provider, `V35`):** Supports **Cloudflare Turnstile** (default), **ALTCHA**, **Google reCAPTCHA v2**, and **hCaptcha** with per-flow policy (`NEVER` / `AFTER_FAILURES` / `ALWAYS`) for login, signup, and password reset, fail-open toggle, write-only AES-256-GCM encrypted secret key, and per-feature IPv4/IPv6/CIDR allowlist.
  - **ALTCHA hardening:** Uses a domain-separated HMAC-SHA-256 subkey (`warden.bot.altcha.hmac.v1`), constant-time HMAC and solution comparisons, a strict integral-number check on solution `number`, multi-node PostgreSQL replay tracking (`altcha_consumed_challenges`, `V57`) with atomic `INSERT ... ON CONFLICT` verification and retention cleanup, and bundled CSP-safe `/js/warden-altcha.js` (requires `HTTPS` or `http://localhost` for `window.crypto.subtle`).
  - **Provider-scoped CSP:** `WardenCspHeaderWriter` widens CSP strictly for the active remote provider (`Turnstile`, `reCAPTCHA v2`, or `hCaptcha`) exclusively on requests that require a challenge, with zero external widening when disabled or using self-hosted `ALTCHA`.
  - **Local inline SVG icons (`v0.8.3`):** Bot Detection provider cards (Cloudflare, ALTCHA, Google, hCaptcha) use local inline SVG icons with zero external CDN assets.
- **Suspicious IP Throttling & Brute-Force Protection:** Bounded Caffeine tracker (`WARDEN_RATE_LIMIT_SUSPICIOUS_IP_MAX_ENTRIES`, default `50000`) supporting `MONITORING` (alert/metric only) and `ACTIVE` (auto-block + HTTP `429` with `Retry-After`) modes, alongside single-account brute-force lockout with `Default` / `Custom` thresholds. Uses a pure-JDK, DNS-free `IpAllowListMatcher` and proxy-safe `ClientIpResolver` (`getRemoteAddr()`). Administrative and operational endpoints (`/admin/**`, `/actuator/**`, `/error/**`) are excluded from IP blocking.
- **Breached Password Detection (HIBP k-anonymity):** Queries the Have I Been Pwned range API with `Add-Padding: true` sending only the first 5 characters of the uppercase SHA-1 digest. Supports `WARN` / `BLOCK` actions, timeout/fail-open settings, and per-flow toggles for `signup`, `password_reset`, and `password_change` (intentionally excluded from login).
- **Security Center hardening:** Time-series metrics (`24h`, `7d`, `30d`, `90d`) use `ClientKeyResolver` cardinality hardening (`SavedRequest` + cached `isKnownClientId`), server-rendered SVG charts with zero JS charting libraries, escaped `metadata_json` display in Alert History, and PostgreSQL `LISTEN/NOTIFY` invalidation for manual/automated IP blocks.

### UI & Multi-Realm Isolation Controls

- **Strict CSP UI feedback:** Warden enforces `script-src 'self'` with no inline `<script>` tags or inline event handlers (`WardenCspHeaderWriter` widens CSP strictly for the active remote bot detection provider — Turnstile, reCAPTCHA v2, or hCaptcha — only when a challenge is active, with zero third-party widening when disabled or using self-hosted `ALTCHA`). Basecoat toast notifications are triggered via Jackson-serialized `HX-Trigger` headers (`warden:toast`) or server-rendered `data-warden-toast` attributes drained by `/js/warden-ui.js`, and button loading spinners are created programmatically via DOM/SVG APIs.
- **Email Provider HTTP Transports & Secret Hygiene (`V36`):** HTTP transports post strictly to allowlisted fixed API hosts (`https://api.resend.com/emails`, `https://api.sendgrid.com/v3/mail/send`, `https://api.eu.sendgrid.com/v3/mail/send`, `https://api.mailgun.net/v3/<domain>/messages`, `https://api.eu.mailgun.net/v3/<domain>/messages`), while Amazon SES SMTP derives `email-smtp.<region>.amazonaws.com` from a validated region. Mailgun sending domains and AWS regions are strictly regex-validated, headers and inputs enforce CRLF/control-character stripping (`EmailTemplateRenderer.sanitizeHeaderValue` and service-level rejection), secrets (`api_key_encrypted` / `encrypted_password`) are write-only AES-256-GCM encrypted and automatically cleared on provider switch, and non-2xx errors are redacted to HTTP status codes without leaking API keys or upstream response bodies.
- **Email Template Rendering & Preview Safety:** Custom email templates (`VERIFICATION_EMAIL`, `PASSWORD_RESET`, `WELCOME_EMAIL`, `BLOCKED_ACCOUNT`, `PASSWORD_BREACH_ALERT`, `USER_INVITATION`, `EMAIL_MFA_CODE`, `PASSWORDLESS_EMAIL_OTP`, `PASSWORDLESS_MAGIC_LINK`, `EMAIL_VERIFICATION_CODE`) use an SSTI-free single-pass `{{ variable }}` renderer with a strict per-template variable allowlist, HTML escaping, CRLF header stripping, and strict URL/open-redirect validation. Admin live previews render inside `<iframe sandbox="">` hydrated safely from a hidden `data-email-preview-source` element.
- **Bulk assignment boundaries:** Admin Console bulk assignment endpoints (group members, group roles, user groups, user roles) deduplicate input IDs, cap each request at **50 IDs** (`MAX_BULK_ASSIGN_SIZE = 50`), and verify every target entity against the active `realm_id` before persisting any membership or role change, rejecting cross-realm references.

### Client Authentication, API Access & Connection Enforcement

- **Zero-downtime secret rotation & strict revocation:** Supports overlapping client secrets with one-time reveal, optional TTL expiration, and explicit revocation, with no legacy secret fallback after revocation/expiry or after switching a client to `none`.
- **Non-Verifiable Callback URI Confirmation:** Optional realm-default and client-level override displaying an interstitial confirmation page before redirecting to non-verifiable callback URIs.
- **`private_key_jwt` (RFC 7523):** Accepts inline public JWKs (max 4 active keys/certificates, rejecting private key material) or SSRF/DNS-rebinding-hardened `jwk_set_url` fetches (`PinnedAddressSslSocketFactory`, `Proxy.NO_PROXY`, redirects disabled), paired with multi-node PostgreSQL-backed `jti` replay protection (`V55`, `oauth2_client_assertion_jtis`, storing only 64-char SHA-256 hex digests via atomic `INSERT ... ON CONFLICT DO UPDATE ... WHERE expires_at <= :now` with bounded 5m default / 15m max TTL and batched `DataRetentionService` cleanup). Note that `Spring Security 7.1`'s `private_key_jwt` converter requires `client_id`.
- **mTLS (`tls_client_auth` & `self_signed_tls_client_auth`):** Reads exclusively from `jakarta.servlet.request.X509Certificate` (ignoring spoofable proxy headers), performs full-chain `checkValidity()` and constant-time pinned key verification, and issues `cnf.x5t#S256` certificate-bound access tokens.
- **RFC 8707 Resource Indicators & Scope Matrix:** Realm-scoped APIs enforce atomic scope pruning on delete, independent `USER_DELEGATED` / `CLIENT_M2M` grants, strict `resource` validation (`invalid_target` / `invalid_scope`), exact `aud` assignment with the minimum non-null TTL override, and refresh-token preservation/non-escalation (including refresh requests without `resource`).
- **Draft `authorization_code` fail-closed handling (`v0.8.2`):** `WardenRegisteredClientRepository` skips `authorization_code` when `redirectUris` is empty, returning `null` (HTTP `400` `[invalid_request]` on `/oauth2/authorize`) when no runnable grants remain while preserving any other configured non-redirect grants.
- **Server-side `client_id` generation (`v0.8.3`):** The Create Client modal omits manual `client_id` input and generates 32-character Base62 IDs server-side via `SecureRandom` with bounded collision retry. Explicit `clientId` values remain supported on the REST API, `RealmImportService`, and legacy POST requests.
- **Confirmation dialog & IP block form hardening (`v0.8.3`):** Destructive confirmations (`confirm_dialog.jte`, `#email-reset-dialog`) use native Basecoat `.alert-dialog[role="alertdialog"]` without close buttons or backdrop-click dismissal, and a leftover hidden `value="false"` input was removed from `blockedIps.jte`.
- **General secret non-exposure:** Client secrets, API keys, passwords, authorization codes, and private keys are never logged or exposed in rendered snippets or URLs.
- **Server-side `Third-party` consent & one-time flash secret (`v0.8.2`):** Creating a client marked `Third-party` enforces `firstParty=false` and `requireConsent=true` server-side regardless of submitted form flags; newly generated client secrets are revealed strictly via one-time flash state and never placed in URLs or logs.
- **Native Application ID validation (`V37`) & `.well-known` App Links (`v0.9.0`):** `ClientApplicationIdsValidator` enforces format, length, and deduplication rules on `ios_team_id`, `ios_bundle_id`, `android_package_name`, and `android_sha256_fingerprints` across the Admin Console, Client REST API, and realm import paths. Stateless `GET /.well-known/apple-app-site-association` and `GET /.well-known/assetlinks.json` endpoints are strictly scoped to enabled realms and enabled clients with normalized uppercase SHA-256 Android fingerprints, exposing zero secrets or internal IDs.
- **Per-Client Connections:** Enforces per-client Password, Passkey (primary passwordless login only — `TOTP` / recovery-code MFA 2nd factor via `MfaLoginController` unaffected), and External IdP toggles server-side across `GET`/`POST /realms/{realm}/login`, passkey login, and IdP initiation/callback via `ClientKeyResolver.resolvePendingOAuth2ClientId(...)`. Direct Admin Console / Account Portal logins continue using realm settings.

### User Invitations, Email MFA & Delivery Hardening (`v0.9.0`)

- **Invitation Tokens:** `SecureRandom` 32-byte URL-safe tokens stored only as SHA-256 hex digests (`token_hash`); link-scanner-safe `GET` (no state mutation), atomic single-use `POST` with CSRF, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, resend token rotation + cooldown, and rejected invalid/expired/revoked tokens are never echoed.
- **Email MFA OTPs & Policy:** `SecureRandom` numeric OTP stored only as a per-challenge salted hash (`code_hash` + `salt`), constant-time verification (`MessageDigest.isEqual`), single-use consumption, max attempts (`5`), resend cooldown & IP/user rate limiting, strictly restricted to `email_verified = true` users, and zero OTP logging or URL exposure. `mfa_policy = ALWAYS` enforces interactive MFA (blocking `uv=false` passkey bypass) with an admin self-lockout guard.
- **Email Delivery Hardening:** Delivery failure `WARN` logs redact passwords and API keys (`[REDACTED]`), and blank SMTP usernames skip decrypting/passing stored passwords (`mail.smtp.auth=false`, `mail.smtp.sasl.enable=false`).

### B2B Organizations & Native OAuth2 Integrity (`v1.0.0`)

- **Cross-Org & Cross-Realm Isolation:** Org-scoped `organization_roles` are strictly separated from realm roles; FK and service-level checks prevent assigning roles, groups, connections, or applications across organizations or realms; deleting an organization removes only its links without deleting realm users; realm-disabled connections cannot be added or re-enabled (`HTTP 422`).
- **Domain Verification & Squatting Protection:** Pure-Java RFC 1035 DNS TXT resolver (`NativeDnsTxtResolver`) with bounded timeouts (`WARDEN_DNS_TIMEOUT_MS`, max `30000` ms) and response sizes avoids JNDI reflection/provider hazards; a partial unique index (`WHERE status = 'VERIFIED'`) prevents unverified domain squatting; `Organization Discovery` is permitted only on `VERIFIED` domains.
- **Safe Org Invitations (Existing Accounts):** Existing realm users invited to an organization are never overwritten or silently joined on `GET` or anonymous `POST` — password proof (or an authenticated matching account) is required before atomic single-use token consumption and role assignment.
- **Branding, Auth & Enumeration Protections:** Branding `logo_url` restricts unsafe schemes (`javascript:` and `data:` blocked) and colors enforce strict `#RRGGBB` with theme-scoped CSS (`:root:not(.dark)` / `.dark`); non-member organization login denials avoid leaking membership counts; M2M `client_credentials` strictly requires an explicit per-org grant or `allow_any_org_m2m`, rejecting unauthorized organization M2M requests (`HTTP 400`).
- **Native OAuth2 Serialization Integrity:** Static Spring Security 7 Jackson 3 module registration in `WardenOAuth2AuthorizationService` combined with unconditional reachability metadata in `reachability-metadata.json` ensures `OAuth2AuthorizationRequest` state is never dropped to `{}` in GraalVM native images.

### Security Hardening & Encrypted OAuth2 Token Storage (`v1.0.1`, `V41`)

- **Cross-Realm OAuth2 & Device Verification Isolation:** `RealmPrincipalEnforcementFilter` and unconditional validator checks prevent sessions authenticated in one realm from obtaining tokens or completing device verification in another realm.
- **Realm Import Secret Resolution Guard:** HTTP/UI realm imports reject/disable `${ENV_VAR}` resolution; startup file-based imports (`WARDEN_IMPORT_LOCATIONS`) restrict expansion strictly to variables prefixed with `WARDEN_IMPORT_SECRET_`.
- **Admin API Audience, Reserved Scopes & Rate Limiting:** `/api/v1/**` strictly requires `aud: "warden:admin-api"` (`["warden:admin-api"]`), the `warden:` scope prefix is reserved and rejected on external resource servers, and a dedicated `admin_api` rate-limit bucket (`WARDEN_RATE_LIMIT_ADMIN_API_CAPACITY`, default `120`) protects Admin API traffic.
- **OAuth2 & Admin API Filter Enforcement:** `IpBlockEnforcementFilter`, `UserSessionRevocationFilter`, and `MfaEnforcementFilter` are wired onto OAuth2 interactive/token and Admin API chains; session revocation deletes `SPRING_SESSION` entries, and OIDC `/connect/logout` revokes `user_sessions`.
- **External OIDC `id_token` Verification & Pinned Outbound HTTP:** External OIDC logins verify `id_token` JWS signature, `iss`, `aud`, `exp`, `nonce`, and `sub`. Outbound requests for Webhooks, IdPs, and Client JWKS share a DNS-rebinding-safe pinned HTTP client blocking IPv6 transition ranges and rejecting plain `http://` targets by default (`WARDEN_IDP_ALLOW_INSECURE_TARGETS=false`, `WARDEN_WEBHOOKS_ALLOW_INSECURE_TARGETS=false`).
- **`V41` SHA-256 Hash-Indexed & Encrypted OAuth2 Tokens:** `oauth2_authorizations` token, code, and state values are stored encrypted at rest using `KeyEncryptionService` (`v1:` AES-256-GCM prefix) and indexed exclusively via `VARCHAR(64)` SHA-256 hex digest columns (`*_hash`), eliminating plaintext tokens in PostgreSQL and preventing `2,704`-byte B-Tree index failures on large RS256 JWTs. Legacy unprefixed rows remain readable until expiration.
- **Non-Transactional Crypto/SMTP, Invite Lockout & Link-Scanner-Safe Email Verification:** Argon2 hashing and outbound SMTP/HTTP calls run outside `@Transactional` boundaries in `UserInvitationService` and `EmailMfaService`. Existing-user org invitation password verification enforces `AttackProtectionPolicyService` failure tracking and lockout. `/realms/{realm}/verify-email` uses read-only `GET` confirmation (`Referrer-Policy: no-referrer`, `Cache-Control: no-store`, invalid tokens never echoed) and atomic CSRF-protected `POST` consumption.
- **Scoped `form-action` CSP:** OAuth2 login and consent pages omit `form-action 'self'` so cross-origin redirects work in browsers while `/admin/**` keeps strict `form-action 'self'` and `script-src 'self'` remains enforced everywhere.

### `v1.2.0` Security Controls (`V42`–`V45`)

- **Refresh Token Reuse Detection (`V42`):** Tracks rotated refresh token SHA-256 hashes in `oauth2_refresh_token_history` and revokes the full authorization family upon reuse detection.
- **`ES256` & `EdDSA` (`Ed25519`) Signing Keys:** Modern elliptic-curve signing keys with private key material encrypted at rest and never exposed in JWKS responses (`d` omitted).
- **Access Mode, Waitlist & Signup Abuse Protection (`V43`):** Realm-scoped `OPEN`/`INVITE_ONLY`/`WAITLIST` enforcement, email/domain allowlist and blocklist rules, offline disposable email domain blocking, and optional `+tag` email alias blocking.
- **Passwordless Email OTP & Magic Link (`V44`):** Single-use salted/SHA-256-hashed challenges with rate limiting, max attempts, and link-scanner-safe `GET` confirm + `POST` consume flows.
- **Trusted Devices (`V45`):** 256-bit `SecureRandom` tokens stored strictly as SHA-256 hex digests, delivered via realm-scoped `HttpOnly; SameSite=Lax; Path=/realms/{realm}` cookies (`warden_td_<realm>`), strictly validated per `(realm_id, user_id)`, immediately cleared on mismatch, and automatically revoked on password change, password reset, MFA reset, or revoking all sessions.
- **Conditional MFA & WebAuthn 2FA (`V45`):** Centralized `ADMINS_ONLY`/`ALWAYS` evaluation, user-scoped WebAuthn second-factor verification reusing enrolled passkeys with dedicated session challenge isolation and atomic `signCount` checks, plus backend dependency enforcement (no Recovery Codes without TOTP, no enforced MFA with zero enabled strategies).
- **Password History (`V45`):** Per-realm `password_history_count` capped at `12` to bound worst-case Argon2 verification checks executed outside DB transactions.

### `v1.7.4` Security Controls

- **Mandatory `private_key_jwt` `jti` Replay Protection:** Enforces mandatory `jti` claims on `private_key_jwt` client assertions with fail-closed replay protection.
- **Session-Bound OAuth2 Revocation:** Single- and multi-session revocation cascades to session-bound OAuth2 authorizations and refresh token history.
- **Password Reset & Registration Hardening:** Adds `Referrer-Policy: no-referrer` and `Cache-Control: no-store` on `/reset-password` and code-only registration verification user-enumeration parity.
- **MFA & JIT Org Guards:** Enforces `ADMINS_ONLY` last-factor protection on Email MFA and delegated realm admins, and restricts HRD + Enterprise SSO JIT organization membership to verified domains and newly created users only.
- **Entra ID, EdDSA & CSP Hardening:** Validates multi-tenant Microsoft Entra ID issuers and external `EdDSA` ID tokens, tightens Chromium CSP `form-action` allowances on interactive flows, hardens OAuth2/OIDC SPA CORS preflights, and prevents `/admin` link leaks on realm-branded error pages.
- **Audit Export & Realm Import Safety:** Neutralizes spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`) before RFC 4180 quoting in Admin Console CSV audit log exports (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`), and always imports `organization_domains` as `PENDING` with `discoveryEnabled=false` and a fresh verification token (never trusting exported verification state).

### `v1.7.0`–`v1.7.3` Security Controls (`V58` & Hardening)

- **Branding & Theme CSS Isolation (`V58`):** Self-hosted OFL fonts and validated `--wb-*` theme CSS (`/realms/{realm}/branding/theme.css`) with Tailwind v4 auth theme isolation and hardened DOM logo rendering.
- **Stateless CSRF & OAuth2 Redirect Hardening:** Hardened OAuth2 redirects, stateless CSRF chains, and `HX-Redirect` handling on session expiry.
- **Passkey MFA Removal & Audit Context:** Hardened passkey MFA removal and attached IP/User-Agent context to role audit events.
- **Module Boundaries & Minimal Attack Surface:** Enforced Spring Modulith 2.1.3 strict boundaries, zero-cycle ArchUnit checks, and multi-arch Distroless GraalVM 25 native container images.

### `v1.6.1` Security Controls (`V57`)

- **HTTPS & SMTP SSRF Socket Pinning:** Pinned resolved public IP addresses at the socket layer across outbound HTTPS and SMTP/STARTTLS connections (`PinnedAddressSslSocketFactory`, `PinnedAddressSocketFactory`, `OutboundUrlValidator`).
- **Multi-Node PostgreSQL ALTCHA Replay Protection (`V57`):** Migrated ALTCHA challenge replay tracking from node-local memory to PostgreSQL (`altcha_consumed_challenges`) with atomic `INSERT ... ON CONFLICT` verification and retention cleanup.
- **Org-Scoped SCIM Isolation & Unified Lifecycle Revocation:** Tightened org-scoped SCIM isolation, blocked auto-linking against unverified emails, centralized user revocation in `UserLifecycleService`, and enforced fail-closed session checks in `UserSessionRevocationFilter`.
- **Same-Factor MFA, Super Admin & Import Guards:** Blocked reusing the same factor across primary and 2FA steps, enforced org SSO-only policies on passwordless flows, verified `master` `ADMIN` status live with immediate session revocation, prevented delegated admins from toggling `realm.enabled` on import, and unified rate-limit/IP-block matching via `ProtectedEndpointMatcher`.

### `v1.6.0` Security Controls (`V56`)

- **SCIM 2.0 Bearer Tokens & Two-Step Deletion (`V56`):** Generates 256-bit `wscim_` tokens returned once on creation, stored strictly as 64-character lowercase SHA-256 hex digests in `scim_tokens`, and verified in constant time under stateless `ScimSecurityConfiguration` (`/realms/{realm}/scim/v2/**`). Permanent deletion (`?permanent=true` or Admin Console `/delete`) enforces a two-step safety guard rejecting `ACTIVE` tokens (`409 Conflict` / error flash) and records `SCIM_TOKEN_CREATED`, `SCIM_TOKEN_REVOKED`, and `SCIM_TOKEN_DELETED` audit events without leaking raw tokens or hashes.
- **Zero Cross-Organization Enumeration & Filter Safety:** Organization-scoped SCIM tokens isolate reads and writes to their assigned organization (`404` on out-of-scope IDs, uniform `400 invalidValue` on missing vs out-of-org group members) and preserve multi-org users/groups on unlink. RFC 7644 filter queries are parsed via an allowlisted pure-Java recursive-descent AST with parameterized SQL bindings only, and `REALM_VIEWER` accounts are blocked (`403`) from SCIM token management.
- **Synchronous Deprovisioning Kill-Switch:** User deactivation (`active: false`) or deletion revokes HTTP sessions, OAuth2 authorizations/refresh tokens, and trusted MFA devices within the same transaction and enqueues OIDC Back-Channel Logout notifications (`ON DELETE SET NULL (user_id)` preserves pending deliveries after hard user deletes). See [docs/scim-provisioning.md](docs/scim-provisioning.md).

### `v1.5.0` Security Controls (`V53`–`V55`)

- **Zero-Downtime Master Key Rotation & AAD Binding:** `KeyEncryptionService` supports a multi-key keyring (`WARDEN_SECURITY_MASTER_KEY_ID`, `WARDEN_SECURITY_PREVIOUS_MASTER_KEYS[_FILE]`), encrypts all new secrets as `v2:<keyId>:` AES-256-GCM envelopes with immutable `EncryptionContext` AAD binding across all 7 encrypted tables, maintains HMAC-SHA256 verification continuity across the keyring (`AltchaService`, `PasswordlessAuthService`), and provides idempotent `FOR UPDATE SKIP LOCKED` + CAS batch re-encryption (`WARDEN_SECURITY_MASTER_KEY_REENCRYPT_ON_STARTUP=true`). See [docs/master-key-rotation.md](docs/master-key-rotation.md).
- **Multi-Node `private_key_jwt` JTI Replay Protection (`V55`):** Enforces single-use `jti` validation atomically across all nodes in `oauth2_client_assertion_jtis` using deterministic SHA-256 hashes (raw `jti` never persisted or logged), short-circuiting invalid JWT assertions before DB writes, and purging expired entries via `DataRetentionService`.
- **Home Realm Discovery Anti-Enumeration (`V54`):** Routes strictly on `VERIFIED` + `discovery_enabled = TRUE` organization domains in the current realm without querying local users, converging unknown emails, unverified domains, and disallowed clients identically to `LOCAL_CREDENTIALS`, with rate limiting on `POST /realms/{realm}/login/discover`. See [docs/home-realm-discovery.md](docs/home-realm-discovery.md).
- **Tenant SQL & ArchUnit Guardrails:** Scoped `SecurityAlertRepository.bumpOccurrence`, `UserSessionQueryRepository.touchIfStale`, and `DelegatedRealmAdminRepository.deleteByTargetRealmIdAndId` explicitly by tenant ID, backed by `WardenArchitectureTest` enforcing zero unscoped `CrudRepository` calls on tenant-scoped repositories.

### `v1.4.0` Security Controls (`V50`–`V52`)

- **Account Linking (`V50`):** Defaults to `MANUAL_ONLY` (preventing silent account takeover on unverified email collisions); `VERIFIED_EMAIL_AUTO` requires verified emails on both sides; self-service linking uses a CSRF-protected session-bound `LINK` flow; unlinking enforces `SELECT ... FOR UPDATE` anti-lockout protection so a user's last authentication method cannot be removed accidentally.
- **OAuth2 Device Authorization Grant — RFC 8628 (`V51`):** Enforces explicit CSRF-protected `POST` approval on `/oauth2/device_verification` (never auto-approves on `GET` per RFC 8628 §5.4), unambiguous `XXXX-XXXX` user codes, multi-node `SELECT ... FOR UPDATE` `slow_down` interval backoff, `access_denied` / `expired_token` / single-use replay guards, rate limiting, and cross-realm session isolation.
- **Bulk User Import & Lazy Argon2id Upgrade (`V52`):** Bounds payloads to 5 MB and 1,000 rows; rejects plaintext passwords, `{noop}`/`{...}` prefixes, MD5/SHA-1, BCrypt cost `> 14`, PBKDF2 iterations `< 10,000` or `> 1,000,000`, and oversized Argon2id parameters; executes verification and lazy Argon2id re-hashing strictly outside DB transactions via `Argon2Bulkhead` and persists upgrades via atomic SQL CAS (`credentials.secret_hash`) without logging or echoing raw hashes or `private_metadata`; `REALM_VIEWER` is blocked with `403` on UI and POST import endpoints.

### `v1.3.0` Security Controls (`V46`–`V49` & OIDC Conformance)

- **OIDC Back-Channel Logout 1.0 (`V46`):** Opaque `oidc_sid` values, fresh `logout+jwt` tokens signed with the realm's active key (`RS256`/`ES256`/`EdDSA`) excluding forbidden ID token claims, and SSRF-safe pinned HTTP delivery via a transactional outbox (`FOR UPDATE SKIP LOCKED`) with save-time URI validation.
- **OIDC Conformance Authorization Hardening:** Enforces `prompt=none`, `prompt=login`, and `max_age` re-authentication semantics server-side, rejects unsupported `request`/`request_uri` parameters explicitly, redirects missing `response_type` safely per RFC 6749 §4.1.2.1, and supports realm-aware default logout redirects.
- **User Metadata & Claim Templates (`V47`):** `public_metadata` and `private_metadata` (`JSONB`) enforce strict 16 KB size limits, 5-level nesting depth caps, and duplicate-key rejection; `private_metadata` is never leaked to `/userinfo` by default, and declarative `ClaimTemplateRule` mappings reject 20 reserved JWT claims with zero scripting engine.
- **Fine-Grained `Role → Permission` RBAC (`V48`):** Realm-isolated permissions prevent cross-realm assignment and emit `"permissions"` conditionally on Access Tokens only (excluded from ID Tokens by default).
- **Delegated Realm Admin (`V49`):** `REALM_ADMIN` and `REALM_VIEWER` grants restrict access to explicitly assigned non-`master` realms; blocks privilege escalation, realm deletion, and delegated-admin self-management; denies `REALM_VIEWER` mutations, `/export`, and `private_metadata` visibility; enforces immediate revocation on the next request; and applies `ADMINS_ONLY` MFA policy to delegated admins.
