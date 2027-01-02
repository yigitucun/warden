package com.yigitucun.warden.webhook.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.webhook.domain.WebhookDelivery;
import com.yigitucun.warden.webhook.domain.WebhookDeliveryStatus;
import org.jspecify.annotations.Nullable;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class WebhookDeliveryRepository {

	private final JdbcClient jdbcClient;

	public WebhookDeliveryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public WebhookDelivery insert(WebhookDelivery delivery) {
		this.jdbcClient.sql("""
				INSERT INTO webhook_deliveries (
				    id, webhook_id, realm_id, event_id, event_type, payload,
				    status, attempt_count, next_attempt_at, last_http_status,
				    last_error, delivered_at, created_at
				)
				VALUES (
				    :id, :webhookId, :realmId, :eventId, :eventType, CAST(:payload AS jsonb),
				    :status, :attemptCount, :nextAttemptAt, :lastHttpStatus,
				    :lastError, :deliveredAt, :createdAt
				)
				""")
				.param("id", delivery.id())
				.param("webhookId", delivery.webhookId())
				.param("realmId", delivery.realmId())
				.param("eventId", delivery.eventId())
				.param("eventType", delivery.eventType())
				.param("payload", delivery.payload())
				.param("status", delivery.status().name())
				.param("attemptCount", delivery.attemptCount())
				.param("nextAttemptAt", Timestamp.from(delivery.nextAttemptAt()))
				.param("lastHttpStatus", delivery.lastHttpStatus())
				.param("lastError", delivery.lastError())
				.param("deliveredAt", delivery.deliveredAt() != null ? Timestamp.from(delivery.deliveredAt()) : null)
				.param("createdAt", Timestamp.from(delivery.createdAt()))
				.update();
		return delivery;
	}

	/**
	 * Lists recent deliveries for a realm, intentionally omitting the JSONB {@code payload} column.
	 */
	public List<WebhookDelivery> findRecentByRealmId(UUID realmId, int limit) {
		return findRecentByRealmId(realmId, null, null, limit);
	}

	/**
	 * Lists recent deliveries for a realm with optional webhook and status filters,
	 * intentionally omitting the JSONB {@code payload} column.
	 */
	public List<WebhookDelivery> findRecentByRealmId(
			UUID realmId,
			@Nullable UUID webhookId,
			@Nullable WebhookDeliveryStatus status,
			int limit
	) {
		StringBuilder sql = new StringBuilder("""
				SELECT id, webhook_id, realm_id, event_id, event_type,
				       status, attempt_count, next_attempt_at, last_http_status,
				       last_error, delivered_at, created_at
				FROM webhook_deliveries
				WHERE realm_id = :realmId
				""");
		if (webhookId != null) {
			sql.append("  AND webhook_id = :webhookId\n");
		}
		if (status != null) {
			sql.append("  AND status = :status\n");
		}
		sql.append("""
				ORDER BY created_at DESC, id DESC
				LIMIT :limit
				""");
		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString())
				.param("realmId", realmId);
		if (webhookId != null) {
			spec = spec.param("webhookId", webhookId);
		}
		if (status != null) {
			spec = spec.param("status", status.name());
		}
		return spec.param("limit", limit)
				.query(WebhookDeliveryRepository::mapSummaryRow)
				.list();
	}

	public Optional<WebhookDelivery> findByRealmIdAndId(UUID realmId, UUID id) {
		return this.jdbcClient.sql("""
				SELECT id, webhook_id, realm_id, event_id, event_type, payload::text AS payload,
				       status, attempt_count, next_attempt_at, last_http_status,
				       last_error, delivered_at, created_at
				FROM webhook_deliveries
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("realmId", realmId)
				.param("id", id)
				.query(WebhookDeliveryRepository::mapRow)
				.optional();
	}

	public List<WebhookDelivery> claimDueDeliveries(Instant now, Instant leaseUntil, int maxAttempts, int limit) {
		int effectiveMaxAttempts = Math.max(1, maxAttempts);
		Timestamp nowTs = Timestamp.from(now);
		this.jdbcClient.sql("""
				WITH exhausted AS (
				    SELECT id
				    FROM webhook_deliveries
				    WHERE status IN ('PENDING', 'FAILED')
				      AND next_attempt_at <= :now
				      AND attempt_count >= :maxAttempts
				    ORDER BY next_attempt_at ASC, created_at ASC
				    LIMIT :limit
				    FOR UPDATE SKIP LOCKED
				)
				UPDATE webhook_deliveries d
				SET status = 'DEAD',
				    last_error = COALESCE(d.last_error, 'Delivery exceeded maximum attempts after interrupted processing')
				FROM exhausted
				WHERE d.id = exhausted.id
				""")
				.param("now", nowTs)
				.param("maxAttempts", effectiveMaxAttempts)
				.param("limit", limit)
				.update();

		return this.jdbcClient.sql("""
				WITH due AS (
				    SELECT id
				    FROM webhook_deliveries
				    WHERE status IN ('PENDING', 'FAILED')
				      AND next_attempt_at <= :now
				      AND attempt_count < :maxAttempts
				    ORDER BY next_attempt_at ASC, created_at ASC
				    LIMIT :limit
				    FOR UPDATE SKIP LOCKED
				)
				UPDATE webhook_deliveries d
				SET status = 'PENDING',
				    next_attempt_at = :leaseUntil,
				    attempt_count = d.attempt_count + 1
				FROM due
				WHERE d.id = due.id
				RETURNING d.id, d.webhook_id, d.realm_id, d.event_id, d.event_type,
				          d.payload::text AS payload, d.status, d.attempt_count,
				          d.next_attempt_at, d.last_http_status, d.last_error,
				          d.delivered_at, d.created_at
				""")
				.param("now", nowTs)
				.param("leaseUntil", Timestamp.from(leaseUntil))
				.param("maxAttempts", effectiveMaxAttempts)
				.param("limit", limit)
				.query(WebhookDeliveryRepository::mapRow)
				.list();
	}

	public boolean markSucceeded(UUID realmId, UUID id, int expectedAttemptCount, int httpStatus, Instant deliveredAt) {
		int updated = this.jdbcClient.sql("""
				UPDATE webhook_deliveries
				SET status = 'SUCCEEDED',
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
				.param("httpStatus", httpStatus)
				.param("deliveredAt", Timestamp.from(deliveredAt))
				.update();
		return updated > 0;
	}

	public boolean markFailedOrDead(
			UUID realmId,
			UUID id,
			WebhookDeliveryStatus status,
			int expectedAttemptCount,
			Instant nextAttemptAt,
			Integer httpStatus,
			String lastError
	) {
		int updated = this.jdbcClient.sql("""
				UPDATE webhook_deliveries
				SET status = :status,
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
				.param("status", status.name())
				.param("expectedAttemptCount", expectedAttemptCount)
				.param("nextAttemptAt", Timestamp.from(nextAttemptAt))
				.param("httpStatus", httpStatus)
				.param("lastError", lastError)
				.update();
		return updated > 0;
	}

	public int requeueForRetry(UUID realmId, UUID id, Instant nextAttemptAt) {
		return this.jdbcClient.sql("""
				UPDATE webhook_deliveries
				SET status = 'PENDING',
				    attempt_count = 0,
				    next_attempt_at = :nextAttemptAt,
				    last_error = NULL
				WHERE realm_id = :realmId
				  AND id = :id
				  AND status IN ('FAILED', 'DEAD')
				""")
				.param("realmId", realmId)
				.param("id", id)
				.param("nextAttemptAt", Timestamp.from(nextAttemptAt))
				.update();
	}

	public OutboxBacklogSnapshot findDueBacklog(Instant now) {
		return this.jdbcClient.sql("""
				SELECT COUNT(*) AS due_count,
				       MIN(created_at) AS oldest_created_at
				FROM webhook_deliveries
				WHERE status IN ('PENDING', 'FAILED')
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

	private static WebhookDelivery mapRow(ResultSet rs, int rowNum) throws SQLException {
		return mapRow(rs, rs.getString("payload"));
	}

	private static WebhookDelivery mapSummaryRow(ResultSet rs, int rowNum) throws SQLException {
		return mapRow(rs, null);
	}

	private static WebhookDelivery mapRow(ResultSet rs, String payload) throws SQLException {
		Timestamp nextAttemptAt = rs.getTimestamp("next_attempt_at");
		Timestamp deliveredAt = rs.getTimestamp("delivered_at");
		Timestamp createdAt = rs.getTimestamp("created_at");
		int httpStatusRaw = rs.getInt("last_http_status");
		Integer lastHttpStatus = rs.wasNull() ? null : httpStatusRaw;
		return new WebhookDelivery(
				rs.getObject("id", UUID.class),
				rs.getObject("webhook_id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getObject("event_id", UUID.class),
				rs.getString("event_type"),
				payload,
				WebhookDeliveryStatus.valueOf(rs.getString("status")),
				rs.getInt("attempt_count"),
				nextAttemptAt != null ? nextAttemptAt.toInstant() : Instant.EPOCH,
				lastHttpStatus,
				rs.getString("last_error"),
				deliveredAt != null ? deliveredAt.toInstant() : null,
				createdAt != null ? createdAt.toInstant() : Instant.EPOCH
		);
	}

}
