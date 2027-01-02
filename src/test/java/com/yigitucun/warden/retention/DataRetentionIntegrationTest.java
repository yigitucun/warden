package com.yigitucun.warden.retention;

import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import javax.sql.DataSource;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.retention.application.DataRetentionProperties;
import com.yigitucun.warden.retention.application.DataRetentionResult;
import com.yigitucun.warden.retention.application.DataRetentionService;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;

class DataRetentionIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private DataSource dataSource;

	@Autowired
	private JdbcClient jdbcClient;

	@Autowired
	private PlatformTransactionManager transactionManager;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private DataRetentionService dataRetentionService;

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM SPRING_SESSION").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
		this.jdbcClient.sql("DELETE FROM webhook_deliveries").update();
		this.jdbcClient.sql("DELETE FROM realm_webhooks").update();
		this.jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		this.jdbcClient.sql("DELETE FROM user_action_tokens").update();
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.clientService.findAllByRealm(realm.id())
						.forEach(client -> this.clientService.delete(realm.id(), client.id()));
				this.userService.findAllByRealm(realm.id())
						.forEach(user -> this.userService.delete(realm.id(), user.id()));
				this.realmService.delete(realm.id());
			}
		}
	}

	@Test
	void purgesExpiredRecordsWhilePreservingActiveAndRecentPendingRows() {
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		Realm realm = this.realmService.create("ret-" + suffix, "Retention " + suffix);
		User user = this.userService.create(realm.id(), "user-" + suffix, "user-" + suffix + "@example.com", "User", "Test");
		OAuth2Client client = this.clientService.create(
				realm.id(),
				"ret-client-" + suffix,
				new OAuth2ClientSettings(
						"Retention Client",
						List.of("client_secret_basic"),
						List.of("authorization_code", "refresh_token"),
						List.of("https://app.example.com/cb"),
						List.of(),
						List.of("openid"),
						false,
						false,
						300,
						3600
				)
		).client();

		Instant now = Instant.now();
		Instant old120d = now.minus(Duration.ofDays(120));
		Instant old45d = now.minus(Duration.ofDays(45));
		Instant old14d = now.minus(Duration.ofDays(14));
		Instant recent1d = now.minus(Duration.ofDays(1));
		Instant future1d = now.plus(Duration.ofDays(1));

		// 1. audit_logs: 1 old (120d), 1 recent (1d)
		UUID oldAuditId = UUID.randomUUID();
		UUID recentAuditId = UUID.randomUUID();
		insertAuditLog(oldAuditId, realm.id(), old120d);
		insertAuditLog(recentAuditId, realm.id(), recent1d);

		// 2. webhook_deliveries: old SUCCEEDED, old DEAD, stale PENDING (45d), stale FAILED (45d),
		//    recent PENDING (14d - must keep!), recent SUCCEEDED (1d - must keep!)
		UUID webhookId = UUID.randomUUID();
		insertWebhook(webhookId, realm.id(), old45d);
		UUID oldSucceededDelivery = UUID.randomUUID();
		UUID oldDeadDelivery = UUID.randomUUID();
		UUID stalePendingDelivery = UUID.randomUUID();
		UUID staleFailedDelivery = UUID.randomUUID();
		UUID recentPendingDelivery = UUID.randomUUID();
		UUID recentSucceededDelivery = UUID.randomUUID();
		insertWebhookDelivery(oldSucceededDelivery, webhookId, realm.id(), "SUCCEEDED", old45d);
		insertWebhookDelivery(oldDeadDelivery, webhookId, realm.id(), "DEAD", old45d);
		insertWebhookDelivery(stalePendingDelivery, webhookId, realm.id(), "PENDING", old45d);
		insertWebhookDelivery(staleFailedDelivery, webhookId, realm.id(), "FAILED", old45d);
		insertWebhookDelivery(recentPendingDelivery, webhookId, realm.id(), "PENDING", old14d);
		insertWebhookDelivery(recentSucceededDelivery, webhookId, realm.id(), "SUCCEEDED", recent1d);

		// 3. oauth2_authorizations: 1 fully expired (14d ago), 1 with expired access token but valid refresh token (must keep!)
		String expiredAuthId = "auth-expired-" + suffix;
		String activeRefreshAuthId = "auth-active-" + suffix;
		insertOAuth2Authorization(expiredAuthId, realm.id(), client.id(), user.username(), old14d, old14d);
		insertOAuth2Authorization(activeRefreshAuthId, realm.id(), client.id(), user.username(), old14d, future1d);

		// 4. user_action_tokens: 1 expired (14d ago), 1 active (expires tomorrow)
		UUID expiredTokenId = UUID.randomUUID();
		UUID activeTokenId = UUID.randomUUID();
		insertActionToken(expiredTokenId, realm.id(), user.id(), "hash-exp-" + suffix, old14d, null, old14d);
		insertActionToken(activeTokenId, realm.id(), user.id(), "hash-act-" + suffix, future1d, null, recent1d);

		// 5. user_sessions: 1 old revoked (45d), 1 old inactive (45d), 1 recent active (1d)
		UUID oldRevokedSession = UUID.randomUUID();
		UUID oldInactiveSession = UUID.randomUUID();
		UUID activeSession = UUID.randomUUID();
		insertUserSession(oldRevokedSession, realm.id(), user.id(), "sid-rev-" + suffix, old45d, old45d, old45d);
		insertUserSession(oldInactiveSession, realm.id(), user.id(), "sid-inact-" + suffix, old45d, old45d, null);
		insertUserSession(activeSession, realm.id(), user.id(), "sid-act-" + suffix, recent1d, recent1d, null);

		// 6. SPRING_SESSION (+ SPRING_SESSION_ATTRIBUTES cascade): 1 expired, 1 active
		String expiredSpringSessionId = UUID.randomUUID().toString();
		String activeSpringSessionId = UUID.randomUUID().toString();
		insertSpringSession(expiredSpringSessionId, old14d, recent1d);
		insertSpringSessionAttribute(expiredSpringSessionId, "SPRING_SECURITY_CONTEXT");
		insertSpringSession(activeSpringSessionId, recent1d, future1d);
		insertSpringSessionAttribute(activeSpringSessionId, "SPRING_SECURITY_CONTEXT");

		DataRetentionResult result = this.dataRetentionService.runCleanup();

		assertThat(result.lockAcquired()).isTrue();
		assertThat(result.auditLogsDeleted()).isGreaterThanOrEqualTo(1);
		assertThat(result.webhookDeliveriesDeleted()).isGreaterThanOrEqualTo(4);
		assertThat(result.oauth2AuthorizationsDeleted()).isGreaterThanOrEqualTo(1);
		assertThat(result.actionTokensDeleted()).isGreaterThanOrEqualTo(1);
		assertThat(result.userSessionsDeleted()).isGreaterThanOrEqualTo(2);
		assertThat(result.springSessionsDeleted()).isGreaterThanOrEqualTo(1);

		// Verify exact rows removed vs preserved
		assertThat(rowExists("audit_logs", "id", oldAuditId)).isFalse();
		assertThat(rowExists("audit_logs", "id", recentAuditId)).isTrue();

		assertThat(rowExists("webhook_deliveries", "id", oldSucceededDelivery)).isFalse();
		assertThat(rowExists("webhook_deliveries", "id", oldDeadDelivery)).isFalse();
		assertThat(rowExists("webhook_deliveries", "id", stalePendingDelivery)).isFalse();
		assertThat(rowExists("webhook_deliveries", "id", staleFailedDelivery)).isFalse();
		assertThat(rowExists("webhook_deliveries", "id", recentPendingDelivery)).isTrue();
		assertThat(rowExists("webhook_deliveries", "id", recentSucceededDelivery)).isTrue();

		assertThat(rowExists("oauth2_authorizations", "id", expiredAuthId)).isFalse();
		assertThat(rowExists("oauth2_authorizations", "id", activeRefreshAuthId)).isTrue();

		assertThat(rowExists("user_action_tokens", "id", expiredTokenId)).isFalse();
		assertThat(rowExists("user_action_tokens", "id", activeTokenId)).isTrue();

		assertThat(rowExists("user_sessions", "id", oldRevokedSession)).isFalse();
		assertThat(rowExists("user_sessions", "id", oldInactiveSession)).isFalse();
		assertThat(rowExists("user_sessions", "id", activeSession)).isTrue();

		assertThat(rowExists("SPRING_SESSION", "PRIMARY_ID", expiredSpringSessionId)).isFalse();
		assertThat(rowExists("SPRING_SESSION_ATTRIBUTES", "SESSION_PRIMARY_ID", expiredSpringSessionId)).isFalse();
		assertThat(rowExists("SPRING_SESSION", "PRIMARY_ID", activeSpringSessionId)).isTrue();
		assertThat(rowExists("SPRING_SESSION_ATTRIBUTES", "SESSION_PRIMARY_ID", activeSpringSessionId)).isTrue();
	}

	@Test
	void skipsTablesWhenRetentionDurationIsZeroOrDisabled() {
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		Realm realm = this.realmService.create("retz-" + suffix, "Retention Zero " + suffix);
		UUID oldAuditId = UUID.randomUUID();
		insertAuditLog(oldAuditId, realm.id(), Instant.now().minus(Duration.ofDays(365)));
		String expiredSpringSessionId = UUID.randomUUID().toString();
		insertSpringSession(expiredSpringSessionId, Instant.now().minus(Duration.ofDays(2)), Instant.now().minus(Duration.ofHours(1)));

		DataRetentionProperties props = new DataRetentionProperties();
		props.setAuditLogMaxAge(Duration.ZERO);
		props.setWebhookDeliveryMaxAge(Duration.ZERO);
		props.setWebhookDeliveryStalePendingMaxAge(Duration.ZERO);
		props.setOauth2AuthorizationGracePeriod(Duration.ZERO);
		props.setActionTokenGracePeriod(Duration.ZERO);
		props.setUserSessionMaxAge(Duration.ZERO);
		props.setSpringSessionEnabled(false);

		DataRetentionService disabledService = new DataRetentionService(
				this.dataSource,
				this.jdbcClient,
				this.transactionManager,
				props,
				new SimpleMeterRegistry()
		);

		DataRetentionResult result = disabledService.runCleanup();

		assertThat(result.lockAcquired()).isTrue();
		assertThat(result.totalDeleted()).isZero();
		assertThat(rowExists("audit_logs", "id", oldAuditId)).isTrue();
		assertThat(rowExists("SPRING_SESSION", "PRIMARY_ID", expiredSpringSessionId)).isTrue();
	}

	@Test
	void skipsCleanupWhenSessionAdvisoryLockIsHeldByAnotherConnection() throws Exception {
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		Realm realm = this.realmService.create("retl-" + suffix, "Retention Lock " + suffix);
		UUID oldAuditId = UUID.randomUUID();
		insertAuditLog(oldAuditId, realm.id(), Instant.now().minus(Duration.ofDays(120)));

		try (Connection otherConnection = this.dataSource.getConnection()) {
			try (PreparedStatement lockStmt = otherConnection.prepareStatement("SELECT pg_try_advisory_lock(?)")) {
				lockStmt.setLong(1, DataRetentionService.ADVISORY_LOCK_KEY);
				try (ResultSet rs = lockStmt.executeQuery()) {
					assertThat(rs.next() && rs.getBoolean(1)).isTrue();
				}
			}

			try {
				DataRetentionResult skipped = this.dataRetentionService.runCleanup();
				assertThat(skipped.lockAcquired()).isFalse();
				assertThat(skipped.totalDeleted()).isZero();
				assertThat(rowExists("audit_logs", "id", oldAuditId)).isTrue();
			}
			finally {
				try (PreparedStatement unlockStmt = otherConnection.prepareStatement("SELECT pg_advisory_unlock(?)")) {
					unlockStmt.setLong(1, DataRetentionService.ADVISORY_LOCK_KEY);
					unlockStmt.execute();
				}
			}
		}

		// Once released, cleanup acquires the lock and purges the expired row
		DataRetentionResult afterRelease = this.dataRetentionService.runCleanup();
		assertThat(afterRelease.lockAcquired()).isTrue();
		assertThat(afterRelease.auditLogsDeleted()).isGreaterThanOrEqualTo(1);
		assertThat(rowExists("audit_logs", "id", oldAuditId)).isFalse();
	}

	@Test
	void respectsTimeBudgetAndCommitsCompletedBatchesIndependently() {
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		Realm realm = this.realmService.create("retb-" + suffix, "Retention Budget " + suffix);
		Instant baseNow = Instant.now();
		Instant old120d = baseNow.minus(Duration.ofDays(120));
		for (int i = 0; i < 5; i++) {
			insertAuditLog(UUID.randomUUID(), realm.id(), old120d);
		}

		DataRetentionProperties props = new DataRetentionProperties();
		props.setBatchSize(2);
		props.setMaxRunDuration(Duration.ofSeconds(10));
		props.setWebhookDeliveryMaxAge(Duration.ZERO);
		props.setWebhookDeliveryStalePendingMaxAge(Duration.ZERO);
		props.setOauth2AuthorizationGracePeriod(Duration.ZERO);
		props.setActionTokenGracePeriod(Duration.ZERO);
		props.setUserSessionMaxAge(Duration.ZERO);
		props.setSpringSessionEnabled(false);

		// First call (now) -> baseNow; second call (batch 1 check) -> baseNow + 1s;
		// third call (batch 2 check) -> baseNow + 15s (budget exhausted).
		AtomicInteger tick = new AtomicInteger(0);
		Clock advancingClock = new Clock() {
			@Override
			public ZoneOffset getZone() {
				return ZoneOffset.UTC;
			}

			@Override
			public Clock withZone(java.time.ZoneId zone) {
				return this;
			}

			@Override
			public Instant instant() {
				int step = tick.getAndIncrement();
				if (step == 0) {
					return baseNow;
				}
				if (step == 1) {
					return baseNow.plusSeconds(1);
				}
				return baseNow.plusSeconds(15);
			}
		};

		DataRetentionService budgetedService = new DataRetentionService(
				this.dataSource,
				this.jdbcClient,
				this.transactionManager,
				props,
				new SimpleMeterRegistry(),
				advancingClock
		);

		DataRetentionResult firstRun = budgetedService.runCleanup();
		assertThat(firstRun.lockAcquired()).isTrue();
		assertThat(firstRun.auditLogsDeleted()).isEqualTo(2);

		Long remaining = this.jdbcClient.sql("SELECT COUNT(*) FROM audit_logs WHERE realm_id = :realmId")
				.param("realmId", realm.id())
				.query(Long.class)
				.single();
		assertThat(remaining).isEqualTo(3L);
	}

	@Test
	void roundRobinSchedulingPreventsAuditLogBacklogFromStarvingLaterTables() {
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		Realm realm = this.realmService.create("retrr-" + suffix, "Retention RR " + suffix);
		Instant baseNow = Instant.now();
		Instant old120d = baseNow.minus(Duration.ofDays(120));
		for (int i = 0; i < 16; i++) {
			insertAuditLog(UUID.randomUUID(), realm.id(), old120d);
		}
		for (int i = 0; i < 3; i++) {
			insertSpringSession(UUID.randomUUID().toString(), old120d, baseNow.minus(Duration.ofHours(2)));
		}

		DataRetentionProperties props = new DataRetentionProperties();
		props.setBatchSize(2);
		props.setMaxRunDuration(Duration.ofSeconds(10));
		props.setWebhookDeliveryMaxAge(Duration.ZERO);
		props.setWebhookDeliveryStalePendingMaxAge(Duration.ZERO);
		props.setBackchannelLogoutDeliveryMaxAge(Duration.ZERO);
		props.setBackchannelLogoutDeliveryStalePendingMaxAge(Duration.ZERO);
		props.setOauth2AuthorizationGracePeriod(Duration.ZERO);
		props.setActionTokenGracePeriod(Duration.ZERO);
		props.setUserSessionMaxAge(Duration.ZERO);
		props.setSecurityIpBlockCleanupEnabled(false);
		props.setSecurityMetricBucketMaxAge(Duration.ZERO);
		props.setSecurityResolvedAlertMaxAge(Duration.ZERO);
		props.setSpringSessionEnabled(true);

		// Active tasks: audit_logs, oauth2_client_assertion_jtis, email_mfa_challenges,
		// altcha_consumed_challenges, user_trusted_devices, SPRING_SESSION (6 tasks).
		// Allow exactly 6 batch checks (1 full round) before exhausting the budget.
		AtomicInteger tick = new AtomicInteger(0);
		Clock oneRoundClock = new Clock() {
			@Override
			public ZoneOffset getZone() {
				return ZoneOffset.UTC;
			}

			@Override
			public Clock withZone(java.time.ZoneId zone) {
				return this;
			}

			@Override
			public Instant instant() {
				int step = tick.getAndIncrement();
				if (step == 0) {
					return baseNow;
				}
				if (step <= 6) {
					return baseNow.plusSeconds(1);
				}
				return baseNow.plusSeconds(15);
			}
		};

		DataRetentionService roundRobinService = new DataRetentionService(
				this.dataSource,
				this.jdbcClient,
				this.transactionManager,
				props,
				new SimpleMeterRegistry(),
				oneRoundClock
		);

		DataRetentionResult result = roundRobinService.runCleanup();
		assertThat(result.lockAcquired()).isTrue();
		assertThat(result.auditLogsDeleted()).isEqualTo(2);
		assertThat(result.springSessionsDeleted()).isEqualTo(2);
	}

	@Test
	void oauth2AuthorizationsMaxExpiryIndexMatchesRetentionExpression() {
		// Force planner to avoid sequential scan on empty/small table so it selects the
		// expression index if and only if the query expression matches V27 exactly.
		TransactionTemplate tx = new TransactionTemplate(this.transactionManager);
		List<String> planLines = tx.execute(status -> {
			this.jdbcClient.sql("SET LOCAL enable_seqscan = off").update();
			return this.jdbcClient.sql("""
					EXPLAIN (FORMAT TEXT)
					SELECT id FROM oauth2_authorizations
					WHERE (
						authorization_code_expires_at IS NOT NULL
						OR access_token_expires_at IS NOT NULL
						OR oidc_id_token_expires_at IS NOT NULL
						OR refresh_token_expires_at IS NOT NULL
						OR user_code_expires_at IS NOT NULL
						OR device_code_expires_at IS NOT NULL
					)
					AND GREATEST(
						COALESCE(authorization_code_expires_at, '-infinity'::timestamptz),
						COALESCE(access_token_expires_at, '-infinity'::timestamptz),
						COALESCE(oidc_id_token_expires_at, '-infinity'::timestamptz),
						COALESCE(refresh_token_expires_at, '-infinity'::timestamptz),
						COALESCE(user_code_expires_at, '-infinity'::timestamptz),
						COALESCE(device_code_expires_at, '-infinity'::timestamptz)
					) < :cutoff
					LIMIT 100
					""")
					.param("cutoff", Timestamp.from(Instant.now()))
					.query(String.class)
					.list();
		});

		assertThat(planLines).isNotNull();
		assertThat(String.join("\n", planLines)).contains("idx_oauth2_authorizations_max_expiry");
	}

	@Test
	void v53RetentionAndOutboxIndexesArePresentAndSupersededIndexIsDropped() {
		List<String> existingIndexes = this.jdbcClient.sql("""
				SELECT indexname
				FROM pg_indexes
				WHERE schemaname = current_schema()
				  AND indexname IN (
				      'idx_utd_revoked_at',
				      'idx_webhook_deliveries_pending_created_at',
				      'idx_oidc_bcl_deliveries_realm_created_id',
				      'idx_oidc_bcl_deliveries_realm_created'
				  )
				""")
				.query(String.class)
				.list();

		assertThat(existingIndexes).containsExactlyInAnyOrder(
				"idx_utd_revoked_at",
				"idx_webhook_deliveries_pending_created_at",
				"idx_oidc_bcl_deliveries_realm_created_id"
		);
	}

	private void insertAuditLog(UUID id, UUID realmId, Instant createdAt) {
		this.jdbcClient.sql("""
				INSERT INTO audit_logs (id, realm_id, action, created_at)
				VALUES (:id, :realmId, 'LOGIN_SUCCESS', :createdAt)
				""")
				.param("id", id)
				.param("realmId", realmId)
				.param("createdAt", Timestamp.from(createdAt))
				.update();
	}

	private void insertWebhook(UUID id, UUID realmId, Instant createdAt) {
		this.jdbcClient.sql("""
				INSERT INTO realm_webhooks (id, realm_id, name, target_url, secret_encrypted, enabled, event_types, created_at, updated_at)
				VALUES (:id, :realmId, 'Test Hook', 'https://hooks.example.com/events', 'v1:encrypted', TRUE, ARRAY['LOGIN_SUCCESS'], :ts, :ts)
				""")
				.param("id", id)
				.param("realmId", realmId)
				.param("ts", Timestamp.from(createdAt))
				.update();
	}

	private void insertWebhookDelivery(UUID id, UUID webhookId, UUID realmId, String status, Instant createdAt) {
		this.jdbcClient.sql("""
				INSERT INTO webhook_deliveries (
					id, webhook_id, realm_id, event_id, event_type, payload, status, attempt_count, next_attempt_at, created_at
				)
				VALUES (:id, :webhookId, :realmId, :eventId, 'LOGIN_SUCCESS', '{}'::jsonb, :status, 1, :ts, :ts)
				""")
				.param("id", id)
				.param("webhookId", webhookId)
				.param("realmId", realmId)
				.param("eventId", UUID.randomUUID())
				.param("status", status)
				.param("ts", Timestamp.from(createdAt))
				.update();
	}

	private void insertOAuth2Authorization(
			String id,
			UUID realmId,
			UUID clientId,
			String principalName,
			Instant accessExpiresAt,
			Instant refreshExpiresAt
	) {
		this.jdbcClient.sql("""
				INSERT INTO oauth2_authorizations (
					id, realm_id, registered_client_id, principal_name, authorization_grant_type,
					access_token_expires_at, refresh_token_expires_at
				)
				VALUES (:id, :realmId, :clientId, :principalName, 'authorization_code', :accessExp, :refreshExp)
				""")
				.param("id", id)
				.param("realmId", realmId)
				.param("clientId", clientId)
				.param("principalName", principalName)
				.param("accessExp", Timestamp.from(accessExpiresAt))
				.param("refreshExp", Timestamp.from(refreshExpiresAt))
				.update();
	}

	private void insertActionToken(
			UUID id,
			UUID realmId,
			UUID userId,
			String tokenHash,
			Instant expiresAt,
			Instant usedAt,
			Instant createdAt
	) {
		this.jdbcClient.sql("""
				INSERT INTO user_action_tokens (
					id, realm_id, user_id, token_type, token_hash, expires_at, used_at, created_at
				)
				VALUES (:id, :realmId, :userId, 'PASSWORD_RESET', :tokenHash, :expiresAt, :usedAt, :createdAt)
				""")
				.param("id", id)
				.param("realmId", realmId)
				.param("userId", userId)
				.param("tokenHash", tokenHash)
				.param("expiresAt", Timestamp.from(expiresAt))
				.param("usedAt", usedAt != null ? Timestamp.from(usedAt) : null)
				.param("createdAt", Timestamp.from(createdAt))
				.update();
	}

	private void insertUserSession(
			UUID id,
			UUID realmId,
			UUID userId,
			String sessionId,
			Instant createdAt,
			Instant lastAccessedAt,
			Instant revokedAt
	) {
		this.jdbcClient.sql("""
				INSERT INTO user_sessions (
					id, realm_id, user_id, session_id, created_at, last_accessed_at, revoked_at
				)
				VALUES (:id, :realmId, :userId, :sessionId, :createdAt, :lastAccessedAt, :revokedAt)
				""")
				.param("id", id)
				.param("realmId", realmId)
				.param("userId", userId)
				.param("sessionId", sessionId)
				.param("createdAt", Timestamp.from(createdAt))
				.param("lastAccessedAt", Timestamp.from(lastAccessedAt))
				.param("revokedAt", revokedAt != null ? Timestamp.from(revokedAt) : null)
				.update();
	}

	private void insertSpringSession(String primaryId, Instant createdAt, Instant expiryTime) {
		this.jdbcClient.sql("""
				INSERT INTO SPRING_SESSION (
					PRIMARY_ID, SESSION_ID, CREATION_TIME, LAST_ACCESS_TIME, MAX_INACTIVE_INTERVAL, EXPIRY_TIME, PRINCIPAL_NAME
				)
				VALUES (:primaryId, :sessionId, :createdAt, :createdAt, 1800, :expiryTime, 'test-user')
				""")
				.param("primaryId", primaryId)
				.param("sessionId", UUID.randomUUID().toString())
				.param("createdAt", createdAt.toEpochMilli())
				.param("expiryTime", expiryTime.toEpochMilli())
				.update();
	}

	private void insertSpringSessionAttribute(String sessionPrimaryId, String attributeName) {
		this.jdbcClient.sql("""
				INSERT INTO SPRING_SESSION_ATTRIBUTES (SESSION_PRIMARY_ID, ATTRIBUTE_NAME, ATTRIBUTE_BYTES)
				VALUES (:sessionPrimaryId, :attributeName, :attributeBytes)
				""")
				.param("sessionPrimaryId", sessionPrimaryId)
				.param("attributeName", attributeName)
				.param("attributeBytes", "payload".getBytes(StandardCharsets.UTF_8))
				.update();
	}

	private boolean rowExists(String table, String idColumn, Object id) {
		Integer count = this.jdbcClient.sql("SELECT COUNT(*) FROM " + table + " WHERE " + idColumn + " = :id")
				.param("id", id)
				.query(Integer.class)
				.single();
		return count != null && count > 0;
	}

}
