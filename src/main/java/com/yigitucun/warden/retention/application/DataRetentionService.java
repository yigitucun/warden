package com.yigitucun.warden.retention.application;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.function.IntSupplier;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class DataRetentionService {

	private static final Logger log = LoggerFactory.getLogger(DataRetentionService.class);
	private static final long ADVISORY_LOCK_KEY = 0x57415244454E5254L; // "WARDENRT"
	private static final int MAX_BATCHES_PER_TABLE = 20;

	private final JdbcClient jdbcClient;
	private final TransactionTemplate transactionTemplate;
	private final DataRetentionProperties properties;
	private final MeterRegistry meterRegistry;
	private final Clock clock;

	@Autowired
	public DataRetentionService(
			JdbcClient jdbcClient,
			PlatformTransactionManager transactionManager,
			DataRetentionProperties properties,
			MeterRegistry meterRegistry
	) {
		this(jdbcClient, transactionManager, properties, meterRegistry, Clock.systemUTC());
	}

	DataRetentionService(
			JdbcClient jdbcClient,
			PlatformTransactionManager transactionManager,
			DataRetentionProperties properties,
			MeterRegistry meterRegistry,
			Clock clock
	) {
		this.jdbcClient = jdbcClient;
		this.transactionTemplate = new TransactionTemplate(transactionManager);
		this.properties = properties;
		this.meterRegistry = meterRegistry;
		this.clock = clock;
	}

	/**
	 * Runs a single multi-node-safe retention sweep across all eligible tables.
	 * Uses a PostgreSQL transaction-scoped advisory lock so concurrent nodes do not contend.
	 */
	public DataRetentionResult runCleanup() {
		Instant now = this.clock.instant();
		DataRetentionResult result = this.transactionTemplate.execute(status -> {
			Boolean locked = this.jdbcClient.sql("SELECT pg_try_advisory_xact_lock(:lockKey)")
					.param("lockKey", ADVISORY_LOCK_KEY)
					.query(Boolean.class)
					.single();
			if (!Boolean.TRUE.equals(locked)) {
				log.debug("Skipping retention cleanup; another node holds the advisory lock");
				return DataRetentionResult.skipped();
			}

			int batchSize = this.properties.getBatchSize();
			int auditLogs = purgeAuditLogs(now, batchSize);
			int webhookDeliveries = purgeWebhookDeliveries(now, batchSize);
			int oauth2Authorizations = purgeOAuth2Authorizations(now, batchSize);
			int actionTokens = purgeActionTokens(now, batchSize);
			int userSessions = purgeUserSessions(now, batchSize);

			return new DataRetentionResult(
					auditLogs,
					webhookDeliveries,
					oauth2Authorizations,
					actionTokens,
					userSessions,
					true
			);
		});

		if (result == null) {
			return DataRetentionResult.skipped();
		}

		recordDeletedMetric("audit_logs", result.auditLogsDeleted());
		recordDeletedMetric("webhook_deliveries", result.webhookDeliveriesDeleted());
		recordDeletedMetric("oauth2_authorizations", result.oauth2AuthorizationsDeleted());
		recordDeletedMetric("user_action_tokens", result.actionTokensDeleted());
		recordDeletedMetric("user_sessions", result.userSessionsDeleted());

		if (result.totalDeleted() > 0) {
			log.info(
					"Data retention cleanup purged {} rows (audit_logs={}, webhook_deliveries={}, "
							+ "oauth2_authorizations={}, user_action_tokens={}, user_sessions={})",
					result.totalDeleted(),
					result.auditLogsDeleted(),
					result.webhookDeliveriesDeleted(),
					result.oauth2AuthorizationsDeleted(),
					result.actionTokensDeleted(),
					result.userSessionsDeleted()
			);
		}
		return result;
	}

	private int purgeAuditLogs(Instant now, int batchSize) {
		Duration maxAge = this.properties.getAuditLogMaxAge();
		if (!isRetentionActive(maxAge)) {
			return 0;
		}
		Timestamp cutoff = Timestamp.from(now.minus(maxAge));
		return runBoundedBatches(batchSize, () -> this.jdbcClient.sql("""
				DELETE FROM audit_logs
				WHERE id IN (
					SELECT id FROM audit_logs
					WHERE created_at < :cutoff
					LIMIT :batchSize
				)
				""")
				.param("cutoff", cutoff)
				.param("batchSize", batchSize)
				.update());
	}

	private int purgeWebhookDeliveries(Instant now, int batchSize) {
		Duration maxAge = this.properties.getWebhookDeliveryMaxAge();
		if (!isRetentionActive(maxAge)) {
			return 0;
		}
		Timestamp cutoff = Timestamp.from(now.minus(maxAge));
		return runBoundedBatches(batchSize, () -> this.jdbcClient.sql("""
				DELETE FROM webhook_deliveries
				WHERE id IN (
					SELECT id FROM webhook_deliveries
					WHERE status IN ('SUCCEEDED', 'DEAD')
					  AND created_at < :cutoff
					LIMIT :batchSize
				)
				""")
				.param("cutoff", cutoff)
				.param("batchSize", batchSize)
				.update());
	}

	private int purgeOAuth2Authorizations(Instant now, int batchSize) {
		Duration grace = this.properties.getOauth2AuthorizationGracePeriod();
		if (!isRetentionActive(grace)) {
			return 0;
		}
		Timestamp cutoff = Timestamp.from(now.minus(grace));
		return runBoundedBatches(batchSize, () -> this.jdbcClient.sql("""
				DELETE FROM oauth2_authorizations
				WHERE id IN (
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
					LIMIT :batchSize
				)
				""")
				.param("cutoff", cutoff)
				.param("batchSize", batchSize)
				.update());
	}

	private int purgeActionTokens(Instant now, int batchSize) {
		Duration grace = this.properties.getActionTokenGracePeriod();
		if (!isRetentionActive(grace)) {
			return 0;
		}
		Timestamp cutoff = Timestamp.from(now.minus(grace));
		return runBoundedBatches(batchSize, () -> this.jdbcClient.sql("""
				DELETE FROM user_action_tokens
				WHERE id IN (
					SELECT id FROM user_action_tokens
					WHERE expires_at < :cutoff
					   OR (used_at IS NOT NULL AND used_at < :cutoff)
					LIMIT :batchSize
				)
				""")
				.param("cutoff", cutoff)
				.param("batchSize", batchSize)
				.update());
	}

	private int purgeUserSessions(Instant now, int batchSize) {
		Duration maxAge = this.properties.getUserSessionMaxAge();
		if (!isRetentionActive(maxAge)) {
			return 0;
		}
		Timestamp cutoff = Timestamp.from(now.minus(maxAge));
		return runBoundedBatches(batchSize, () -> this.jdbcClient.sql("""
				DELETE FROM user_sessions
				WHERE id IN (
					SELECT id FROM user_sessions
					WHERE (revoked_at IS NOT NULL AND revoked_at < :cutoff)
					   OR last_accessed_at < :cutoff
					LIMIT :batchSize
				)
				""")
				.param("cutoff", cutoff)
				.param("batchSize", batchSize)
				.update());
	}

	private static int runBoundedBatches(int batchSize, IntSupplier batchDelete) {
		int total = 0;
		for (int i = 0; i < MAX_BATCHES_PER_TABLE; i++) {
			int deleted = batchDelete.getAsInt();
			total += deleted;
			if (deleted < batchSize) {
				break;
			}
		}
		return total;
	}

	private static boolean isRetentionActive(Duration duration) {
		return duration != null && !duration.isNegative() && !duration.isZero();
	}

	private void recordDeletedMetric(String table, int deleted) {
		if (deleted > 0 && this.meterRegistry != null) {
			Counter.builder("warden.retention.deleted")
					.description("Total rows purged by the Warden data retention cleanup worker")
					.tag("table", table)
					.register(this.meterRegistry)
					.increment(deleted);
		}
	}

}
