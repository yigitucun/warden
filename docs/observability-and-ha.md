# Observability & Multi-Node High Availability Reference

Warden is designed for stateless horizontal scaling behind a load balancer or Kubernetes Service with **PostgreSQL as its only external dependency**. This guide documents Warden's Prometheus/Micrometer metric inventory, health probe semantics, and multi-node HA architecture.

## Health Endpoints & Kubernetes Probes

Spring Boot Actuator exposes `/actuator/health` and dedicated liveness/readiness probe groups configured in `application.yaml`:

| Endpoint | Included Indicators | Intended Consumer | Behavior on PG `LISTEN/NOTIFY` Disconnect |
| --- | --- | --- | --- |
| `/actuator/health` | Aggregate (`db`, `diskSpace`, `livenessState`, `readinessState`, `pgCacheInvalidation`) | Monitoring / alerting / operators | Reports `pgCacheInvalidation: DOWN` (and aggregate `DOWN`) while disconnected, with `connected`, `reconnectCount`, and `lastConnectedAt` details when `WARDEN_HEALTH_SHOW_DETAILS` allows details. |
| `/actuator/health/liveness` | `livenessState` only | Kubernetes `livenessProbe` | Remains **`200 UP`** — transient listener reconnects never restart pods. |
| `/actuator/health/readiness` | `readinessState` only | Kubernetes `readinessProbe` | Remains **`200 UP`** — transient listener reconnects never evict traffic. |

- Keep `WARDEN_HEALTH_SHOW_DETAILS=never` (default) on public-facing ingress routes.
- When `WARDEN_CACHE_PG_NOTIFY_ENABLED=false` (for example behind PgBouncer in transaction pooling mode), `PgCacheInvalidationHealthIndicator` reports `UP` with `enabled: false, connected: false`.

## Prometheus Metrics Inventory

`/actuator/prometheus` is **disabled by default** (`WARDEN_METRICS_PROMETHEUS_ACCESS=none`). Set `WARDEN_METRICS_PROMETHEUS_ACCESS=read-only` to enable scraping and restrict `/actuator/prometheus` to internal networks at your reverse proxy or ingress.

All Warden custom metrics use strictly bounded, low-cardinality tags (never realm IDs, client IDs, usernames, IPs, or raw JTIs):

### Argon2 Concurrency Bulkhead (`Argon2Bulkhead`)

| Micrometer Name | Prometheus Metric | Type | Tags | Description |
| --- | --- | --- | --- | --- |
| `warden.argon2.permits.available` | `warden_argon2_permits_available` | Gauge | *(none)* | Current available permits in the Argon2 semaphore (`WARDEN_ARGON2_MAX_CONCURRENCY`). |
| `warden.argon2.wait.duration` | `warden_argon2_wait_duration_seconds_*` | Timer | *(none)* | Time spent waiting to acquire an Argon2 permit (`WARDEN_ARGON2_ACQUIRE_TIMEOUT_MS`). |
| `warden.argon2.rejected` | `warden_argon2_rejected_total` | Counter | *(none)* | Requests rejected with HTTP `503` due to bulkhead saturation or interruption. |

### PostgreSQL `LISTEN/NOTIFY` Cache Listener (`PgCacheInvalidationListener`)

| Micrometer Name | Prometheus Metric | Type | Tags | Description |
| --- | --- | --- | --- | --- |
| `warden.cache.pg_listener.connected` | `warden_cache_pg_listener_connected` | Gauge | *(none)* | Dedicated PG listener status (`1` = connected, `0` = disconnected). |
| `warden.cache.pg_listener.reconnects` | `warden_cache_pg_listener_reconnects_total` | Counter | *(none)* | Total listener reconnections after initial startup (each reconnect triggers a full local cache flush). |
| `warden.cache.pg_listener.notifications` | `warden_cache_pg_listener_notifications_total` | Counter | `cache` (`realm`, `oauth2-client`, `jwk`, `idp`, `realm-branding`, `realm-smtp`, `realm-forward-auth`, `forward-auth-user`, `realm-webhook`, `attack-protection-settings`, `security-ip-blocks`, `email-templates`, `super-admin`, `other`) | Total invalidation notifications received on `warden_cache_invalidation`. |

### Core Caffeine Caches (`CaffeineCacheMetrics`)

Standard Micrometer cache meters (`cache_gets_total{result="hit"|"miss"}`, `cache_size`, `cache_evictions_total`, `cache_puts_total`) are bound with the `cache` tag:

| `cache` Tag Value | Backing Service | TTL |
| --- | --- | --- |
| `warden.realm.by_id`, `warden.realm.by_name` | `RealmService` | `2m` |
| `warden.oauth2_client.by_id`, `warden.oauth2_client.by_client_id`, `warden.oauth2_client.known_ids`, `warden.oauth2_client.allowed_web_origins` | `OAuth2ClientCache` | `2m` |
| `warden.jwk.public_set`, `warden.jwk.active_signing` | `JwkKeyService` | `5m` |

### Outbound Delivery Outboxes (`WebhookDeliveryService`, `BackChannelLogoutService`)

| Micrometer Name | Prometheus Metric | Type | Tags | Description |
| --- | --- | --- | --- | --- |
| `warden.outbox.delivery.duration` | `warden_outbox_delivery_duration_seconds_*` | Timer | `queue` (`webhook` \| `backchannel_logout`), `outcome` (`succeeded` \| `retry` \| `dead`) | Duration of outbound HTTP delivery attempts. |
| `warden.outbox.due.count` | `warden_outbox_due_count` | Gauge | `queue` (`webhook` \| `backchannel_logout`) | Cached count of due outbox deliveries waiting to be processed (refreshed at most every `10s`). |
| `warden.outbox.oldest.age.seconds` | `warden_outbox_oldest_age_seconds` | Gauge | `queue` (`webhook` \| `backchannel_logout`) | Cached age in seconds of the oldest due outbox delivery (`0` when empty). |

### Rate Limiter, JWT Signing, Audit & Retention

| Micrometer Name | Prometheus Metric | Type | Tags | Description |
| --- | --- | --- | --- | --- |
| `warden.ratelimit.requests` | `warden_ratelimit_requests_total` | Counter | `bucket` (`auth` \| `token` \| `admin_api` \| `other`), `outcome` (`allowed` \| `rejected`) | HTTP requests evaluated by `RateLimitingFilter`. |
| `warden.oauth2.token.signed` | `warden_oauth2_token_signed_seconds_*` | Timer | `alg` (`RS256` \| `ES256` \| `EdDSA` \| `other`) | Duration of OAuth2/OIDC JWT signing operations (`WardenJwtEncoder`). |
| `warden.audit.events` | `warden_audit_events_total` | Counter | `action` (`AuditAction` enum name) | Security and administrative audit events recorded after transaction commit. |
| `warden.retention.deleted` | `warden_retention_deleted_total` | Counter | `table` (`audit_logs`, `webhook_deliveries`, `oidc_backchannel_logout_deliveries`, `oauth2_authorizations`, `oauth2_refresh_token_history`, `oauth2_client_assertion_jtis`, `user_action_tokens`, `passwordless_login_challenges`, `email_mfa_challenges`, `altcha_consumed_challenges`, `user_trusted_devices`, `user_sessions`, `spring_session`, `security_ip_blocks`, `security_metric_buckets`, `security_alerts`) | Rows purged per sweep by `DataRetentionService`. |

## Multi-Node High Availability Architecture

> **PostgreSQL Prerequisite:** Migration `V27` requires the PostgreSQL **`pg_trgm`** extension. On managed PostgreSQL services (AWS RDS, Cloud SQL, Azure Flexible Server, Neon, Supabase), pre-install `CREATE EXTENSION IF NOT EXISTS pg_trgm;` if the application database user is not a superuser.

### PostgreSQL `LISTEN/NOTIFY` Cache Coherence

- `PgCacheInvalidationListener` holds **1 dedicated non-pooled JDBC connection** (`ApplicationName=warden-cache-listener`, `tcpKeepAlive=true`, `connectTimeout=10`, `socketTimeout >= 15`) outside HikariCP (`WARDEN_DB_POOL_MAX_SIZE`). Size PostgreSQL `max_connections` for `(replicas * (WARDEN_DB_POOL_MAX_SIZE + 1))` plus 1 transient retention advisory-lock connection.
- Runs a `connection.isValid(5)` heartbeat every **30 seconds** and reconnects with exponential backoff (`500ms` → `15s`).
- On every reconnect after initial connect, invokes `CacheInvalidationService.invalidateAllLocal()` so no node retains stale realm, client, JWK, IdP, branding, SMTP, webhook, or IP block entries missed during a network partition.
- If deploying behind **PgBouncer in transaction pooling mode**, disable `LISTEN/NOTIFY` with `WARDEN_CACHE_PG_NOTIFY_ENABLED=false`; bounded short Caffeine TTLs (`2m`–`5m`) act as the fallback.

### Distributed `private_key_jwt` JTI Replay Protection (`V55`)

- `WardenJwtAssertionReplayCache` enforces RFC 7523 `private_key_jwt` `jti` single-use semantics across all replicas via PostgreSQL table `oauth2_client_assertion_jtis` keyed by `(realm_id, client_id, jti_hash)`.
- Stores only a deterministic 64-character lowercase SHA-256 hex digest of `jti` so unbounded `jti` strings cannot bloat indexes and raw `jti` values are never stored or logged.
- Uses an atomic PostgreSQL upsert (`INSERT ... ON CONFLICT (realm_id, client_id, jti_hash) DO UPDATE SET expires_at = EXCLUDED.expires_at, created_at = EXCLUDED.created_at WHERE oauth2_client_assertion_jtis.expires_at <= :now`): active replays across concurrent threads or separate pods affect `0` rows and fail immediately with HTTP `401 invalid_client`, while expired rows awaiting cleanup do not permanently block reuse.
- Stored `expires_at` is bounded to a `5m` default / `15m` max lifetime, and standard JWT claim validation short-circuits before writing to PostgreSQL so invalid/expired assertions do not pollute the table.
- `DataRetentionService` purges expired rows (`expires_at < :now`) in bounded batches using `idx_oauth2_client_assertion_jtis_expires_at`.

### Graceful Worker Shutdown, Outbox Safety & Retention Locking

- **Graceful shutdown (`PollingLifecycleWorker`):** `WebhookDeliveryWorker`, `BackChannelLogoutWorker`, and `DataRetentionWorker` share a `SmartLifecycle` virtual-thread loop woken via `CountDownLatch` (25s join timeout inside `WARDEN_SHUTDOWN_TIMEOUT=30s`) instead of interrupting in-flight DB commits or HTTP calls.
- **Transactional outboxes:** `WebhookDeliveryRepository` and `BackChannelLogoutDeliveryRepository` claim work via `FOR UPDATE SKIP LOCKED` with 2-minute leases and sweep exhausted poison-pill rows (`attempt_count >= maxAttempts`) to terminal `DEAD`/`FAILED` states automatically.
- **Retention coordination:** `DataRetentionService` acquires PostgreSQL session advisory lock `ADVISORY_LOCK_KEY` (`0x57415244454E5254L`) on a dedicated non-pooled connection (`ApplicationName=warden-retention-lock`) so only one node purges expired rows at a time within `WARDEN_RETENTION_MAX_RUN_DURATION`, using round-robin batch scheduling across all 16 retention tables so large `audit_logs` backlogs cannot starve other tables.
- **Remaining node-local controls:** Per-node IP rate limiting (`CaffeineRateLimiter`), `CaffeineSuspiciousIpTracker` (Suspicious IP Throttling & Bot `AFTER_FAILURES` counters), and the `PasswordlessAuthService` non-existent-email cooldown cache remain in-memory per replica (ALTCHA replay tracking moved to PostgreSQL `altcha_consumed_challenges` in `V57`). In multi-replica deployments, also enforce ingress / reverse-proxy rate limits alongside Warden's per-node buckets.
