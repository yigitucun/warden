package com.yigitucun.warden.oauth2.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.oauth2.domain.BackChannelLogoutDelivery;
import com.yigitucun.warden.oauth2.domain.BackChannelLogoutDeliveryStatus;
import org.jspecify.annotations.Nullable;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class BackChannelLogoutDeliveryRepository {

	private final JdbcClient jdbcClient;

	public BackChannelLogoutDeliveryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public List<LogoutTarget> findSessionTargets(UUID realmId, String oidcSid) {
		return this.jdbcClient.sql("""
				SELECT DISTINCT ON (c.id)
				       c.id AS registered_client_id,
				       c.client_id,
				       c.backchannel_logout_uri,
				       c.backchannel_logout_session_required,
				       a.oidc_sid,
				       a.oidc_issuer,
				       a.oidc_subject
				FROM oauth2_authorizations a
				JOIN oauth2_clients c
				  ON c.realm_id = a.realm_id
				 AND c.id = a.registered_client_id
				WHERE a.realm_id = :realmId
				  AND a.oidc_sid = :oidcSid
				  AND c.enabled = TRUE
				  AND c.backchannel_logout_uri IS NOT NULL
				  AND (a.oidc_id_token_hash IS NOT NULL OR a.access_token_hash IS NOT NULL)
				ORDER BY c.id,
				         a.oidc_id_token_issued_at DESC NULLS LAST,
				         a.access_token_issued_at DESC NULLS LAST
				""")
				.param("realmId", realmId)
				.param("oidcSid", oidcSid)
				.query(BackChannelLogoutDeliveryRepository::mapTargetRow)
				.list();
	}

	public List<LogoutTarget> findMultiSessionTargets(UUID realmId, List<String> oidcSids) {
		if (oidcSids == null || oidcSids.isEmpty()) {
			return List.of();
		}
		return this.jdbcClient.sql("""
				SELECT DISTINCT ON (c.id, a.oidc_sid)
				       c.id AS registered_client_id,
				       c.client_id,
				       c.backchannel_logout_uri,
				       c.backchannel_logout_session_required,
				       a.oidc_sid,
				       a.oidc_issuer,
				       a.oidc_subject
				FROM oauth2_authorizations a
				JOIN oauth2_clients c
				  ON c.realm_id = a.realm_id
				 AND c.id = a.registered_client_id
				WHERE a.realm_id = :realmId
				  AND a.oidc_sid = ANY(:oidcSids)
				  AND c.enabled = TRUE
				  AND c.backchannel_logout_uri IS NOT NULL
				  AND (a.oidc_id_token_hash IS NOT NULL OR a.access_token_hash IS NOT NULL)
				ORDER BY c.id,
				         a.oidc_sid,
				         a.oidc_id_token_issued_at DESC NULLS LAST,
				         a.access_token_issued_at DESC NULLS LAST
				""")
				.param("realmId", realmId)
				.param("oidcSids", oidcSids.toArray(String[]::new))
				.query(BackChannelLogoutDeliveryRepository::mapTargetRow)
				.list();
	}

	public List<LogoutTarget> findUserTargets(UUID realmId, String principalName) {
		return this.jdbcClient.sql("""
				SELECT DISTINCT ON (c.id, COALESCE(a.oidc_sid, ''))
				       c.id AS registered_client_id,
				       c.client_id,
				       c.backchannel_logout_uri,
				       c.backchannel_logout_session_required,
				       a.oidc_sid,
				       a.oidc_issuer,
				       a.oidc_subject
				FROM oauth2_authorizations a
				JOIN oauth2_clients c
				  ON c.realm_id = a.realm_id
				 AND c.id = a.registered_client_id
				WHERE a.realm_id = :realmId
				  AND a.principal_name = :principalName
				  AND c.enabled = TRUE
				  AND c.backchannel_logout_uri IS NOT NULL
				  AND (a.oidc_id_token_hash IS NOT NULL OR a.access_token_hash IS NOT NULL)
				ORDER BY c.id,
				         COALESCE(a.oidc_sid, ''),
				         a.oidc_id_token_issued_at DESC NULLS LAST,
				         a.access_token_issued_at DESC NULLS LAST
				""")
				.param("realmId", realmId)
				.param("principalName", principalName)
				.query(BackChannelLogoutDeliveryRepository::mapTargetRow)
				.list();
	}

	public BackChannelLogoutDelivery insert(BackChannelLogoutDelivery delivery) {
		this.jdbcClient.sql("""
				INSERT INTO oidc_backchannel_logout_deliveries (
				    id, realm_id, registered_client_id, client_id, user_id, oidc_sid,
				    issuer, target_uri, logout_token_jti, subject, status,
				    attempt_count, max_attempts, next_attempt_at,
				    last_http_status, last_error, created_at, delivered_at
				)
				VALUES (
				    :id, :realmId, :registeredClientId, :clientId, :userId, :oidcSid,
				    :issuer, :targetUri, :logoutTokenJti, :subject, :status,
				    :attemptCount, :maxAttempts, :nextAttemptAt,
				    :lastHttpStatus, :lastError, :createdAt, :deliveredAt
				)
				""")
				.param("id", delivery.id())
				.param("realmId", delivery.realmId())
				.param("registeredClientId", delivery.registeredClientId())
				.param("clientId", delivery.clientId())
				.param("userId", delivery.userId())
				.param("oidcSid", delivery.oidcSid())
				.param("issuer", delivery.issuer())
				.param("targetUri", delivery.targetUri())
				.param("logoutTokenJti", delivery.logoutTokenJti())
				.param("subject", delivery.subject())
				.param("status", delivery.status().name())
				.param("attemptCount", delivery.attemptCount())
				.param("maxAttempts", delivery.maxAttempts())
				.param("nextAttemptAt", Timestamp.from(delivery.nextAttemptAt()))
				.param("lastHttpStatus", delivery.lastHttpStatus())
				.param("lastError", delivery.lastError())
				.param("createdAt", Timestamp.from(delivery.createdAt()))
				.param("deliveredAt", delivery.deliveredAt() != null ? Timestamp.from(delivery.deliveredAt()) : null)
				.update();
		return delivery;
	}

	public List<BackChannelLogoutDelivery> claimDueDeliveries(Instant now, Instant leaseUntil, int limit) {
		Timestamp nowTs = Timestamp.from(now);
		this.jdbcClient.sql("""
				WITH exhausted AS (
				    SELECT id
				    FROM oidc_backchannel_logout_deliveries
				    WHERE status = 'PENDING'
				      AND next_attempt_at <= :now
				      AND attempt_count >= max_attempts
				    ORDER BY next_attempt_at ASC, created_at ASC
				    LIMIT :limit
				    FOR UPDATE SKIP LOCKED
				)
				UPDATE oidc_backchannel_logout_deliveries d
				SET status = 'FAILED',
				    last_error = COALESCE(d.last_error, 'Delivery exceeded maximum attempts after interrupted processing')
				FROM exhausted
				WHERE d.id = exhausted.id
				""")
				.param("now", nowTs)
				.param("limit", limit)
				.update();

		return this.jdbcClient.sql("""
				WITH due AS (
				    SELECT id
				    FROM oidc_backchannel_logout_deliveries
				    WHERE status = 'PENDING'
				      AND next_attempt_at <= :now
				      AND attempt_count < max_attempts
				    ORDER BY next_attempt_at ASC, created_at ASC
				    LIMIT :limit
				    FOR UPDATE SKIP LOCKED
				)
				UPDATE oidc_backchannel_logout_deliveries d
				SET next_attempt_at = :leaseUntil,
				    attempt_count = d.attempt_count + 1
				FROM due
				WHERE d.id = due.id
				RETURNING d.id, d.realm_id, d.registered_client_id, d.client_id, d.user_id, d.oidc_sid,
				          d.issuer, d.target_uri, d.logout_token_jti, d.subject, d.status,
				          d.attempt_count, d.max_attempts, d.next_attempt_at,
				          d.last_http_status, d.last_error, d.created_at, d.delivered_at
				""")
				.param("now", nowTs)
				.param("leaseUntil", Timestamp.from(leaseUntil))
				.param("limit", limit)
				.query(BackChannelLogoutDeliveryRepository::mapDeliveryRow)
				.list();
	}

	public boolean markDelivered(
			UUID realmId,
			UUID id,
			int expectedAttemptCount,
			String logoutTokenJti,
			int httpStatus,
			Instant deliveredAt
	) {
		int updated = this.jdbcClient.sql("""
				UPDATE oidc_backchannel_logout_deliveries
				SET status = 'DELIVERED',
				    logout_token_jti = :logoutTokenJti,
				    last_http_status = :httpStatus,
				    last_error = NULL,
				    delivered_at = :deliveredAt
				WHERE realm_id = :realmId
				  AND id = :id
				  AND status = 'PENDING'
				  AND attempt_count = :expectedAttemptCount
				""")
				.param("realmId", realmId)
				.param("id", id)
				.param("expectedAttemptCount", expectedAttemptCount)
				.param("logoutTokenJti", logoutTokenJti)
				.param("httpStatus", httpStatus)
				.param("deliveredAt", Timestamp.from(deliveredAt))
				.update();
		return updated > 0;
	}

	public boolean markRetryScheduled(
			UUID realmId,
			UUID id,
			int expectedAttemptCount,
			String logoutTokenJti,
			Instant nextAttemptAt,
			@Nullable Integer httpStatus,
			@Nullable String lastError
	) {
		int updated = this.jdbcClient.sql("""
				UPDATE oidc_backchannel_logout_deliveries
				SET status = 'PENDING',
				    logout_token_jti = :logoutTokenJti,
				    next_attempt_at = :nextAttemptAt,
				    last_http_status = :httpStatus,
				    last_error = :lastError
				WHERE realm_id = :realmId
				  AND id = :id
				  AND status = 'PENDING'
				  AND attempt_count = :expectedAttemptCount
				""")
				.param("realmId", realmId)
				.param("id", id)
				.param("expectedAttemptCount", expectedAttemptCount)
				.param("logoutTokenJti", logoutTokenJti)
				.param("nextAttemptAt", Timestamp.from(nextAttemptAt))
				.param("httpStatus", httpStatus)
				.param("lastError", lastError)
				.update();
		return updated > 0;
	}

	public boolean markFailed(
			UUID realmId,
			UUID id,
			int expectedAttemptCount,
			String logoutTokenJti,
			@Nullable Integer httpStatus,
			@Nullable String lastError
	) {
		int updated = this.jdbcClient.sql("""
				UPDATE oidc_backchannel_logout_deliveries
				SET status = 'FAILED',
				    logout_token_jti = :logoutTokenJti,
				    last_http_status = :httpStatus,
				    last_error = :lastError
				WHERE realm_id = :realmId
				  AND id = :id
				  AND status = 'PENDING'
				  AND attempt_count = :expectedAttemptCount
				""")
				.param("realmId", realmId)
				.param("id", id)
				.param("expectedAttemptCount", expectedAttemptCount)
				.param("logoutTokenJti", logoutTokenJti)
				.param("httpStatus", httpStatus)
				.param("lastError", lastError)
				.update();
		return updated > 0;
	}

	public List<BackChannelLogoutDelivery> findRecentByRealmId(UUID realmId, int limit) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, registered_client_id, client_id, user_id, oidc_sid,
				       issuer, target_uri, logout_token_jti, subject, status,
				       attempt_count, max_attempts, next_attempt_at,
				       last_http_status, last_error, created_at, delivered_at
				FROM oidc_backchannel_logout_deliveries
				WHERE realm_id = :realmId
				ORDER BY created_at DESC, id DESC
				LIMIT :limit
				""")
				.param("realmId", realmId)
				.param("limit", limit)
				.query(BackChannelLogoutDeliveryRepository::mapDeliveryRow)
				.list();
	}

	public Optional<BackChannelLogoutDelivery> findByRealmIdAndId(UUID realmId, UUID id) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, registered_client_id, client_id, user_id, oidc_sid,
				       issuer, target_uri, logout_token_jti, subject, status,
				       attempt_count, max_attempts, next_attempt_at,
				       last_http_status, last_error, created_at, delivered_at
				FROM oidc_backchannel_logout_deliveries
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("realmId", realmId)
				.param("id", id)
				.query(BackChannelLogoutDeliveryRepository::mapDeliveryRow)
				.optional();
	}

	public OutboxBacklogSnapshot findDueBacklog(Instant now) {
		return this.jdbcClient.sql("""
				SELECT COUNT(*) AS due_count,
				       MIN(created_at) AS oldest_created_at
				FROM oidc_backchannel_logout_deliveries
				WHERE status = 'PENDING'
				  AND next_attempt_at <= :now
				""")
				.param("now", Timestamp.from(now))
				.query((rs, rowNum) -> {
					long count = rs.getLong("due_count");
					Timestamp oldest = rs.getTimestamp("oldest_created_at");
					return new OutboxBacklogSnapshot(count, oldest != null ? oldest.toInstant() : null);
				})
				.single();
	}

	public record OutboxBacklogSnapshot(long dueCount, @Nullable Instant oldestCreatedAt) {
	}

	private static LogoutTarget mapTargetRow(ResultSet rs, int rowNum) throws SQLException {
		return new LogoutTarget(
				rs.getObject("registered_client_id", UUID.class),
				rs.getString("client_id"),
				rs.getString("backchannel_logout_uri"),
				rs.getBoolean("backchannel_logout_session_required"),
				rs.getString("oidc_sid"),
				rs.getString("oidc_issuer"),
				rs.getString("oidc_subject")
		);
	}

	private static BackChannelLogoutDelivery mapDeliveryRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp nextAttemptAt = rs.getTimestamp("next_attempt_at");
		Timestamp createdAt = rs.getTimestamp("created_at");
		Timestamp deliveredAt = rs.getTimestamp("delivered_at");
		int httpStatusRaw = rs.getInt("last_http_status");
		Integer lastHttpStatus = rs.wasNull() ? null : httpStatusRaw;
		return new BackChannelLogoutDelivery(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getObject("registered_client_id", UUID.class),
				rs.getString("client_id"),
				rs.getObject("user_id", UUID.class),
				rs.getString("oidc_sid"),
				rs.getString("issuer"),
				rs.getString("target_uri"),
				rs.getString("logout_token_jti"),
				rs.getString("subject"),
				BackChannelLogoutDeliveryStatus.valueOf(rs.getString("status")),
				rs.getInt("attempt_count"),
				rs.getInt("max_attempts"),
				nextAttemptAt != null ? nextAttemptAt.toInstant() : Instant.EPOCH,
				lastHttpStatus,
				rs.getString("last_error"),
				createdAt != null ? createdAt.toInstant() : Instant.EPOCH,
				deliveredAt != null ? deliveredAt.toInstant() : null
		);
	}

	public record LogoutTarget(
			UUID registeredClientId,
			String clientId,
			String targetUri,
			boolean sessionRequired,
			@Nullable String oidcSid,
			@Nullable String issuer,
			@Nullable String subject
	) {
	}

}
