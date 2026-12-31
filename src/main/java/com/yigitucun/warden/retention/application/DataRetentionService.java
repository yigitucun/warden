package com.yigitucun.warden.retention.application;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Properties;
import java.util.function.BooleanSupplier;
import java.util.function.IntSupplier;

import javax.sql.DataSource;

import com.zaxxer.hikari.HikariDataSource;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.jdbc.autoconfigure.JdbcConnectionDetails;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class DataRetentionService {

	private static final Logger log = LoggerFactory.getLogger(DataRetentionService.class);
	public static final long ADVISORY_LOCK_KEY = 0x57415244454E5254L; // "WARDENRT"
	private static final int MAX_BATCHES_PER_TABLE = 10_000;

	private final DataSource dataSource;
	private final JdbcClient jdbcClient;
	private final TransactionTemplate transactionTemplate;
	private final DataRetentionProperties properties;
	private final MeterRegistry meterRegistry;
	private final Clock clock;
	private final @Nullable String lockJdbcUrl;
	private final @Nullable String lockUsername;
	private final @Nullable String lockPassword;

	@Autowired
	public DataRetentionService(
			DataSource dataSource,
			JdbcClient jdbcClient,
			PlatformTransactionManager transactionManager,
			DataRetentionProperties properties,
			MeterRegistry meterRegistry,
			ObjectProvider<JdbcConnectionDetails> connectionDetailsProvider
	) {
		this(
				dataSource,
				jdbcClient,
				transactionManager,
				properties,
				meterRegistry,
				Clock.systemUTC(),
				connectionDetailsProvider != null ? connectionDetailsProvider.getIfAvailable() : null
		);
	}

	public DataRetentionService(
			DataSource dataSource,
			JdbcClient jdbcClient,
			PlatformTransactionManager transactionManager,
			DataRetentionProperties properties,
			MeterRegistry meterRegistry
	) {
		this(dataSource, jdbcClient, transactionManager, properties, meterRegistry, Clock.systemUTC(), null);
	}

	public DataRetentionService(
			DataSource dataSource,
			JdbcClient jdbcClient,
			PlatformTransactionManager transactionManager,
			DataRetentionProperties properties,
			MeterRegistry meterRegistry,
			Clock clock
	) {
		this(dataSource, jdbcClient, transactionManager, properties, meterRegistry, clock, null);
	}

	DataRetentionService(
			DataSource dataSource,
			JdbcClient jdbcClient,
			PlatformTransactionManager transactionManager,
			DataRetentionProperties properties,
			MeterRegistry meterRegistry,
			Clock clock,
			@Nullable JdbcConnectionDetails connectionDetails
	) {
		this.dataSource = dataSource;
		this.jdbcClient = jdbcClient;
		this.transactionTemplate = new TransactionTemplate(transactionManager);
		this.properties = properties;
		this.meterRegistry = meterRegistry;
		this.clock = clock;

		if (connectionDetails != null && hasText(connectionDetails.getJdbcUrl())) {
			this.lockJdbcUrl = connectionDetails.getJdbcUrl();
			this.lockUsername = connectionDetails.getUsername();
			this.lockPassword = connectionDetails.getPassword();
		}
		else if (dataSource instanceof HikariDataSource hikari && hasText(hikari.getJdbcUrl())) {
			this.lockJdbcUrl = hikari.getJdbcUrl();
			this.lockUsername = hikari.getUsername();
			this.lockPassword = hikari.getPassword();
		}
		else {
			this.lockJdbcUrl = null;
			this.lockUsername = null;
			this.lockPassword = null;
		}
	}

	/**
	 * Runs a single multi-node-safe retention sweep across all eligible tables.
	 * Holds a PostgreSQL session-scoped advisory lock on a dedicated non-pooled JDBC connection
	 * (falling back to the DataSource when a direct JDBC URL is unavailable) while committing
	 * each delete batch in its own short transaction within the configured time budget.
	 */
	public DataRetentionResult runCleanup() {
		return runCleanup(() -> true);
	}

	public DataRetentionResult runCleanup(@Nullable BooleanSupplier shouldContinue) {
		BooleanSupplier continueCheck = shouldContinue != null ? shouldContinue : () -> true;
		Instant now = this.clock.instant();
		Instant deadline = now.plus(this.properties.getMaxRunDuration());

		DataRetentionResult result;
		try (Connection lockConnection = openLockConnection()) {
			if (!tryAcquireAdvisoryLock(lockConnection)) {
				log.debug("Skipping retention cleanup; another node holds the advisory lock");
				return DataRetentionResult.skipped();
			}
			try {
				int batchSize = this.properties.getBatchSize();
				int auditLogs = purgeAuditLogs(now, batchSize, deadline, continueCheck);
				int webhookDeliveries = purgeWebhookDeliveries(now, batchSize, deadline, continueCheck);
				int backchannelLogoutDeliveries = purgeBackChannelLogoutDeliveries(now, batchSize, deadline, continueCheck);
				int oauth2Authorizations = purgeOAuth2Authorizations(now, batchSize, deadline, continueCheck);
				int oauth2RefreshTokenHistory = purgeOAuth2RefreshTokenHistory(now, batchSize, deadline, continueCheck);
				int oauth2ClientAssertionJtis = purgeOAuth2ClientAssertionJtis(now, batchSize, deadline, continueCheck);
				int actionTokens = purgeActionTokens(now, batchSize, deadline, continueCheck);
				int passwordlessChallenges = purgePasswordlessChallenges(now, batchSize, deadline, continueCheck);
				int emailMfaChallenges = purgeEmailMfaChallenges(now, batchSize, deadline, continueCheck);
				int altchaConsumedChallenges = purgeAltchaConsumedChallenges(now, batchSize, deadline, continueCheck);
				int trustedDevices = purgeTrustedDevices(now, batchSize, deadline, continueCheck);
				int userSessions = purgeUserSessions(now, batchSize, deadline, continueCheck);
				int springSessions = purgeSpringSessions(now, batchSize, deadline, continueCheck);
				int securityIpBlocks = purgeExpiredSecurityIpBlocks(now, batchSize, deadline, continueCheck);
				int securityMetricBuckets = purgeSecurityMetricBuckets(now, batchSize, deadline, continueCheck);
				int securityAlerts = purgeResolvedSecurityAlerts(now, batchSize, deadline, continueCheck);

				result = new DataRetentionResult(
						auditLogs,
						webhookDeliveries,
						backchannelLogoutDeliveries,
						oauth2Authorizations,
						oauth2RefreshTokenHistory,
						oauth2ClientAssertionJtis,
						actionTokens,
						passwordlessChallenges,
						emailMfaChallenges,
						altchaConsumedChallenges,
						trustedDevices,
						userSessions,
						springSessions,
						securityIpBlocks,
						securityMetricBuckets,
						securityAlerts,
						true
				);
			}
			finally {
				releaseAdvisoryLock(lockConnection);
			}
		}
		catch (SQLException ex) {
			throw new DataAccessResourceFailureException("Failed to coordinate retention advisory lock", ex);
		}

		recordDeletedMetric("audit_logs", result.auditLogsDeleted());
		recordDeletedMetric("webhook_deliveries", result.webhookDeliveriesDeleted());
		recordDeletedMetric("oidc_backchannel_logout_deliveries", result.backchannelLogoutDeliveriesDeleted());
		recordDeletedMetric("oauth2_authorizations", result.oauth2AuthorizationsDeleted());
		recordDeletedMetric("oauth2_refresh_token_history", result.oauth2RefreshTokenHistoryDeleted());
		recordDeletedMetric("oauth2_client_assertion_jtis", result.oauth2ClientAssertionJtisDeleted());
		recordDeletedMetric("user_action_tokens", result.actionTokensDeleted());
		recordDeletedMetric("passwordless_login_challenges", result.passwordlessChallengesDeleted());
		recordDeletedMetric("email_mfa_challenges", result.emailMfaChallengesDeleted());
		recordDeletedMetric("altcha_consumed_challenges", result.altchaConsumedChallengesDeleted());
		recordDeletedMetric("user_trusted_devices", result.trustedDevicesDeleted());
		recordDeletedMetric("user_sessions", result.userSessionsDeleted());
		recordDeletedMetric("spring_session", result.springSessionsDeleted());
		recordDeletedMetric("security_ip_blocks", result.securityIpBlocksDeleted());
		recordDeletedMetric("security_metric_buckets", result.securityMetricBucketsDeleted());
		recordDeletedMetric("security_alerts", result.securityAlertsDeleted());

		if (!continueCheck.getAsBoolean()) {
			log.info("Data retention cleanup stopped early due to graceful shutdown; remaining rows will be processed on the next run");
		}
		else if (isBudgetExhausted(deadline)) {
			log.info(
					"Data retention cleanup reached max run duration ({}); remaining rows will be processed on the next run",
					this.properties.getMaxRunDuration()
			);
		}
		if (result.totalDeleted() > 0) {
			log.info(
					"Data retention cleanup purged {} rows (audit_logs={}, webhook_deliveries={}, "
							+ "oidc_backchannel_logout_deliveries={}, oauth2_authorizations={}, "
							+ "oauth2_refresh_token_history={}, oauth2_client_assertion_jtis={}, user_action_tokens={}, "
							+ "passwordless_login_challenges={}, email_mfa_challenges={}, altcha_consumed_challenges={}, "
							+ "user_trusted_devices={}, user_sessions={}, spring_session={}, "
							+ "security_ip_blocks={}, security_metric_buckets={}, security_alerts={})",
					result.totalDeleted(),
					result.auditLogsDeleted(),
					result.webhookDeliveriesDeleted(),
					result.backchannelLogoutDeliveriesDeleted(),
					result.oauth2AuthorizationsDeleted(),
					result.oauth2RefreshTokenHistoryDeleted(),
					result.oauth2ClientAssertionJtisDeleted(),
					result.actionTokensDeleted(),
					result.passwordlessChallengesDeleted(),
					result.emailMfaChallengesDeleted(),
					result.altchaConsumedChallengesDeleted(),
					result.trustedDevicesDeleted(),
					result.userSessionsDeleted(),
					result.springSessionsDeleted(),
					result.securityIpBlocksDeleted(),
					result.securityMetricBucketsDeleted(),
					result.securityAlertsDeleted()
			);
		}
		return result;
	}

	private Connection openLockConnection() throws SQLException {
		if (this.lockJdbcUrl != null) {
			Properties props = new Properties();
			if (this.lockUsername != null) {
				props.setProperty("user", this.lockUsername);
			}
			if (this.lockPassword != null) {
				props.setProperty("password", this.lockPassword);
			}
			props.setProperty("ApplicationName", "warden-retention-lock");
			props.setProperty("tcpKeepAlive", "true");
			props.setProperty("connectTimeout", "10");
			props.setProperty("socketTimeout", "15");
			Connection connection = DriverManager.getConnection(this.lockJdbcUrl, props);
			connection.setAutoCommit(true);
			return connection;
		}
		return this.dataSource.getConnection();
	}

	private static boolean hasText(@Nullable String value) {
		return value != null && !value.isBlank();
	}

	private boolean tryAcquireAdvisoryLock(Connection connection) throws SQLException {
		try (PreparedStatement stmt = connection.prepareStatement("SELECT pg_try_advisory_lock(?)")) {
			stmt.setLong(1, ADVISORY_LOCK_KEY);
			try (ResultSet rs = stmt.executeQuery()) {
				boolean locked = rs.next() && rs.getBoolean(1);
				if (!connection.getAutoCommit()) {
					connection.commit();
				}
				return locked;
			}
		}
	}

	private void releaseAdvisoryLock(Connection connection) {
		try (PreparedStatement stmt = connection.prepareStatement("SELECT pg_advisory_unlock(?)")) {
			stmt.setLong(1, ADVISORY_LOCK_KEY);
			stmt.execute();
			if (!connection.getAutoCommit()) {
				connection.commit();
			}
		}
		catch (SQLException ex) {
			log.warn("Failed to release retention advisory lock: {}", ex.getMessage());
		}
	}

	private int purgeAuditLogs(Instant now, int batchSize, Instant deadline, BooleanSupplier shouldContinue) {
		Duration maxAge = this.properties.getAuditLogMaxAge();
		if (!isRetentionActive(maxAge)) {
			return 0;
		}
		Timestamp cutoff = Timestamp.from(now.minus(maxAge));
		return runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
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

	private int purgeWebhookDeliveries(Instant now, int batchSize, Instant deadline, BooleanSupplier shouldContinue) {
		int total = 0;
		Duration maxAge = this.properties.getWebhookDeliveryMaxAge();
		if (isRetentionActive(maxAge)) {
			Timestamp cutoff = Timestamp.from(now.minus(maxAge));
			total += runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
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

		Duration stalePendingMaxAge = this.properties.getWebhookDeliveryStalePendingMaxAge();
		if (isRetentionActive(stalePendingMaxAge)) {
			Timestamp staleCutoff = Timestamp.from(now.minus(stalePendingMaxAge));
			total += runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
					DELETE FROM webhook_deliveries
					WHERE id IN (
						SELECT id FROM webhook_deliveries
						WHERE status IN ('PENDING', 'FAILED')
						  AND created_at < :staleCutoff
						LIMIT :batchSize
					)
					""")
					.param("staleCutoff", staleCutoff)
					.param("batchSize", batchSize)
					.update());
		}
		return total;
	}

	private int purgeBackChannelLogoutDeliveries(Instant now, int batchSize, Instant deadline, BooleanSupplier shouldContinue) {
		int total = 0;
		Duration maxAge = this.properties.getBackchannelLogoutDeliveryMaxAge();
		if (isRetentionActive(maxAge)) {
			Timestamp cutoff = Timestamp.from(now.minus(maxAge));
			total += runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
					DELETE FROM oidc_backchannel_logout_deliveries
					WHERE id IN (
						SELECT id FROM oidc_backchannel_logout_deliveries
						WHERE status IN ('DELIVERED', 'FAILED')
						  AND created_at < :cutoff
						LIMIT :batchSize
					)
					""")
					.param("cutoff", cutoff)
					.param("batchSize", batchSize)
					.update());
		}

		Duration stalePendingMaxAge = this.properties.getBackchannelLogoutDeliveryStalePendingMaxAge();
		if (isRetentionActive(stalePendingMaxAge)) {
			Timestamp staleCutoff = Timestamp.from(now.minus(stalePendingMaxAge));
			total += runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
					DELETE FROM oidc_backchannel_logout_deliveries
					WHERE id IN (
						SELECT id FROM oidc_backchannel_logout_deliveries
						WHERE status = 'PENDING'
						  AND created_at < :staleCutoff
						LIMIT :batchSize
					)
					""")
					.param("staleCutoff", staleCutoff)
					.param("batchSize", batchSize)
					.update());
		}
		return total;
	}

	private int purgeOAuth2Authorizations(Instant now, int batchSize, Instant deadline, BooleanSupplier shouldContinue) {
		Duration grace = this.properties.getOauth2AuthorizationGracePeriod();
		if (!isRetentionActive(grace)) {
			return 0;
		}
		Timestamp cutoff = Timestamp.from(now.minus(grace));
		return runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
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

	private int purgeOAuth2RefreshTokenHistory(Instant now, int batchSize, Instant deadline, BooleanSupplier shouldContinue) {
		Duration grace = this.properties.getOauth2AuthorizationGracePeriod();
		if (!isRetentionActive(grace)) {
			return 0;
		}
		Timestamp cutoff = Timestamp.from(now.minus(grace));
		return runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
				DELETE FROM oauth2_refresh_token_history
				WHERE token_hash IN (
					SELECT token_hash FROM oauth2_refresh_token_history
					WHERE expires_at < :cutoff
					LIMIT :batchSize
				)
				""")
				.param("cutoff", cutoff)
				.param("batchSize", batchSize)
				.update());
	}

	private int purgeOAuth2ClientAssertionJtis(Instant now, int batchSize, Instant deadline, BooleanSupplier shouldContinue) {
		Timestamp cutoff = Timestamp.from(now);
		return runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
				DELETE FROM oauth2_client_assertion_jtis
				WHERE ctid IN (
					SELECT ctid FROM oauth2_client_assertion_jtis
					WHERE expires_at < :cutoff
					LIMIT :batchSize
				)
				AND expires_at < :cutoff
				""")
				.param("cutoff", cutoff)
				.param("batchSize", batchSize)
				.update());
	}

	private int purgeActionTokens(Instant now, int batchSize, Instant deadline, BooleanSupplier shouldContinue) {
		Duration grace = this.properties.getActionTokenGracePeriod();
		if (!isRetentionActive(grace)) {
			return 0;
		}
		Timestamp cutoff = Timestamp.from(now.minus(grace));
		return runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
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

	private int purgePasswordlessChallenges(Instant now, int batchSize, Instant deadline, BooleanSupplier shouldContinue) {
		Duration grace = this.properties.getActionTokenGracePeriod();
		if (!isRetentionActive(grace)) {
			return 0;
		}
		Timestamp cutoff = Timestamp.from(now.minus(grace));
		return runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
				DELETE FROM passwordless_login_challenges
				WHERE id IN (
					SELECT id FROM passwordless_login_challenges
					WHERE expires_at < :cutoff
					   OR (consumed_at IS NOT NULL AND consumed_at < :cutoff)
					LIMIT :batchSize
				)
				""")
				.param("cutoff", cutoff)
				.param("batchSize", batchSize)
				.update());
	}

	private int purgeEmailMfaChallenges(Instant now, int batchSize, Instant deadline, BooleanSupplier shouldContinue) {
		Timestamp cutoff = Timestamp.from(now);
		return runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
				DELETE FROM email_mfa_challenges
				WHERE id IN (
					SELECT id FROM email_mfa_challenges
					WHERE expires_at < :cutoff
					LIMIT :batchSize
				)
				""")
				.param("cutoff", cutoff)
				.param("batchSize", batchSize)
				.update());
	}

	private int purgeAltchaConsumedChallenges(Instant now, int batchSize, Instant deadline, BooleanSupplier shouldContinue) {
		Timestamp cutoff = Timestamp.from(now);
		return runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
				DELETE FROM altcha_consumed_challenges
				WHERE ctid IN (
					SELECT ctid FROM altcha_consumed_challenges
					WHERE expires_at < :cutoff
					LIMIT :batchSize
				)
				AND expires_at < :cutoff
				""")
				.param("cutoff", cutoff)
				.param("batchSize", batchSize)
				.update());
	}

	private int purgeTrustedDevices(Instant now, int batchSize, Instant deadline, BooleanSupplier shouldContinue) {
		Timestamp cutoff = Timestamp.from(now);
		return runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
				DELETE FROM user_trusted_devices
				WHERE id IN (
					SELECT id FROM user_trusted_devices
					WHERE expires_at < :cutoff
					   OR revoked_at IS NOT NULL
					LIMIT :batchSize
				)
				""")
				.param("cutoff", cutoff)
				.param("batchSize", batchSize)
				.update());
	}

	private int purgeUserSessions(Instant now, int batchSize, Instant deadline, BooleanSupplier shouldContinue) {
		Duration maxAge = this.properties.getUserSessionMaxAge();
		if (!isRetentionActive(maxAge)) {
			return 0;
		}
		Timestamp cutoff = Timestamp.from(now.minus(maxAge));
		return runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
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

	private int purgeSpringSessions(Instant now, int batchSize, Instant deadline, BooleanSupplier shouldContinue) {
		if (!this.properties.isSpringSessionEnabled()) {
			return 0;
		}
		long cutoffEpochMillis = now.toEpochMilli();
		return runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
				DELETE FROM SPRING_SESSION
				WHERE PRIMARY_ID IN (
					SELECT PRIMARY_ID FROM SPRING_SESSION
					WHERE EXPIRY_TIME < :cutoffEpochMillis
					LIMIT :batchSize
				)
				""")
				.param("cutoffEpochMillis", cutoffEpochMillis)
				.param("batchSize", batchSize)
				.update());
	}

	private int purgeExpiredSecurityIpBlocks(Instant now, int batchSize, Instant deadline, BooleanSupplier shouldContinue) {
		if (!this.properties.isSecurityIpBlockCleanupEnabled()) {
			return 0;
		}
		Timestamp cutoff = Timestamp.from(now);
		return runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
				DELETE FROM security_ip_blocks
				WHERE id IN (
					SELECT id FROM security_ip_blocks
					WHERE expires_at IS NOT NULL
					  AND expires_at < :cutoff
					LIMIT :batchSize
				)
				""")
				.param("cutoff", cutoff)
				.param("batchSize", batchSize)
				.update());
	}

	private int purgeSecurityMetricBuckets(Instant now, int batchSize, Instant deadline, BooleanSupplier shouldContinue) {
		Duration maxAge = this.properties.getSecurityMetricBucketMaxAge();
		if (!isRetentionActive(maxAge)) {
			return 0;
		}
		Timestamp cutoff = Timestamp.from(now.minus(maxAge));
		return runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
				DELETE FROM security_metric_buckets
				WHERE ctid IN (
					SELECT ctid FROM security_metric_buckets
					WHERE bucket_hour < :cutoff
					LIMIT :batchSize
				)
				""")
				.param("cutoff", cutoff)
				.param("batchSize", batchSize)
				.update());
	}

	private int purgeResolvedSecurityAlerts(Instant now, int batchSize, Instant deadline, BooleanSupplier shouldContinue) {
		Duration maxAge = this.properties.getSecurityResolvedAlertMaxAge();
		if (!isRetentionActive(maxAge)) {
			return 0;
		}
		Timestamp cutoff = Timestamp.from(now.minus(maxAge));
		return runBoundedBatches(batchSize, deadline, shouldContinue, () -> this.jdbcClient.sql("""
				DELETE FROM security_alerts
				WHERE id IN (
					SELECT id FROM security_alerts
					WHERE status = 'RESOLVED'
					  AND resolved_at IS NOT NULL
					  AND resolved_at < :cutoff
					LIMIT :batchSize
				)
				""")
				.param("cutoff", cutoff)
				.param("batchSize", batchSize)
				.update());
	}

	private int runBoundedBatches(
			int batchSize,
			Instant deadline,
			BooleanSupplier shouldContinue,
			IntSupplier batchDelete
	) {
		int total = 0;
		for (int i = 0; i < MAX_BATCHES_PER_TABLE; i++) {
			if (!shouldContinue.getAsBoolean() || isBudgetExhausted(deadline)) {
				break;
			}
			Integer deleted = this.transactionTemplate.execute(status -> batchDelete.getAsInt());
			int batchDeleted = deleted != null ? deleted : 0;
			total += batchDeleted;
			if (batchDeleted < batchSize) {
				break;
			}
		}
		return total;
	}

	private boolean isBudgetExhausted(Instant deadline) {
		return !this.clock.instant().isBefore(deadline);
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
