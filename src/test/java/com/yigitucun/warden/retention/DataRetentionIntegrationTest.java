package com.yigitucun.warden.retention;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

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

import static org.assertj.core.api.Assertions.assertThat;

class DataRetentionIntegrationTest extends AbstractIntegrationTest {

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
	void purgesExpiredRecordsWhilePreservingActiveAndPendingRows() {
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

		// 2. webhook_deliveries: 1 old SUCCEEDED, 1 old DEAD, 1 old PENDING (must keep!), 1 recent SUCCEEDED
		UUID webhookId = UUID.randomUUID();
		insertWebhook(webhookId, realm.id(), old45d);
		UUID oldSucceededDelivery = UUID.randomUUID();
		UUID oldDeadDelivery = UUID.randomUUID();
		UUID oldPendingDelivery = UUID.randomUUID();
		UUID recentSucceededDelivery = UUID.randomUUID();
		insertWebhookDelivery(oldSucceededDelivery, webhookId, realm.id(), "SUCCEEDED", old45d);
		insertWebhookDelivery(oldDeadDelivery, webhookId, realm.id(), "DEAD", old45d);
		insertWebhookDelivery(oldPendingDelivery, webhookId, realm.id(), "PENDING", old45d);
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

		DataRetentionResult result = this.dataRetentionService.runCleanup();

		assertThat(result.lockAcquired()).isTrue();
		assertThat(result.auditLogsDeleted()).isGreaterThanOrEqualTo(1);
		assertThat(result.webhookDeliveriesDeleted()).isGreaterThanOrEqualTo(2);
		assertThat(result.oauth2AuthorizationsDeleted()).isGreaterThanOrEqualTo(1);
		assertThat(result.actionTokensDeleted()).isGreaterThanOrEqualTo(1);
		assertThat(result.userSessionsDeleted()).isGreaterThanOrEqualTo(2);

		// Verify exact rows removed vs preserved
		assertThat(rowExists("audit_logs", "id", oldAuditId)).isFalse();
		assertThat(rowExists("audit_logs", "id", recentAuditId)).isTrue();

		assertThat(rowExists("webhook_deliveries", "id", oldSucceededDelivery)).isFalse();
		assertThat(rowExists("webhook_deliveries", "id", oldDeadDelivery)).isFalse();
		assertThat(rowExists("webhook_deliveries", "id", oldPendingDelivery)).isTrue();
		assertThat(rowExists("webhook_deliveries", "id", recentSucceededDelivery)).isTrue();

		assertThat(rowExists("oauth2_authorizations", "id", expiredAuthId)).isFalse();
		assertThat(rowExists("oauth2_authorizations", "id", activeRefreshAuthId)).isTrue();

		assertThat(rowExists("user_action_tokens", "id", expiredTokenId)).isFalse();
		assertThat(rowExists("user_action_tokens", "id", activeTokenId)).isTrue();

		assertThat(rowExists("user_sessions", "id", oldRevokedSession)).isFalse();
		assertThat(rowExists("user_sessions", "id", oldInactiveSession)).isFalse();
		assertThat(rowExists("user_sessions", "id", activeSession)).isTrue();
	}

	@Test
	void skipsTablesWhenRetentionDurationIsZero() {
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		Realm realm = this.realmService.create("retz-" + suffix, "Retention Zero " + suffix);
		UUID oldAuditId = UUID.randomUUID();
		insertAuditLog(oldAuditId, realm.id(), Instant.now().minus(Duration.ofDays(365)));

		DataRetentionProperties props = new DataRetentionProperties();
		props.setAuditLogMaxAge(Duration.ZERO);
		props.setWebhookDeliveryMaxAge(Duration.ZERO);
		props.setOauth2AuthorizationGracePeriod(Duration.ZERO);
		props.setActionTokenGracePeriod(Duration.ZERO);
		props.setUserSessionMaxAge(Duration.ZERO);

		DataRetentionService disabledService = new DataRetentionService(
				this.jdbcClient,
				this.transactionManager,
				props,
				new SimpleMeterRegistry()
		);

		DataRetentionResult result = disabledService.runCleanup();

		assertThat(result.lockAcquired()).isTrue();
		assertThat(result.totalDeleted()).isZero();
		assertThat(rowExists("audit_logs", "id", oldAuditId)).isTrue();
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

	private boolean rowExists(String table, String idColumn, Object id) {
		Integer count = this.jdbcClient.sql("SELECT COUNT(*) FROM " + table + " WHERE " + idColumn + " = :id")
				.param("id", id)
				.query(Integer.class)
				.single();
		return count != null && count > 0;
	}

}
