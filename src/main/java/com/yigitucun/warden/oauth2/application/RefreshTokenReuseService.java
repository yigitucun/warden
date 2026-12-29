package com.yigitucun.warden.oauth2.application;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.attackprotection.domain.SecurityAlertSeverity;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

@Service
public class RefreshTokenReuseService {

	public static final String ALERT_TYPE_REFRESH_TOKEN_REUSE = "REFRESH_TOKEN_REUSE";

	private static final Logger log = LoggerFactory.getLogger(RefreshTokenReuseService.class);
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	private final JdbcClient jdbcClient;
	private final AuditLogService auditLogService;
	private final SecurityEventRecorder securityEventRecorder;
	private final Clock clock;
	private final TransactionOperations txOps;

	@Autowired
	public RefreshTokenReuseService(
			JdbcClient jdbcClient,
			AuditLogService auditLogService,
			SecurityEventRecorder securityEventRecorder,
			PlatformTransactionManager transactionManager
	) {
		this(jdbcClient, auditLogService, securityEventRecorder, Clock.systemUTC(), transactionManager);
	}

	public RefreshTokenReuseService(
			JdbcClient jdbcClient,
			AuditLogService auditLogService,
			SecurityEventRecorder securityEventRecorder,
			Clock clock,
			@Nullable PlatformTransactionManager transactionManager
	) {
		this.jdbcClient = jdbcClient;
		this.auditLogService = auditLogService;
		this.securityEventRecorder = securityEventRecorder;
		this.clock = clock;
		this.txOps = transactionManager != null
				? new TransactionTemplate(transactionManager)
				: TransactionOperations.withoutTransaction();
	}

	/**
	 * Atomically transitions an {@code ACTIVE}, non-expired refresh token hash to {@code CONSUMED}.
	 *
	 * <p>Uses a single conditional {@code UPDATE ... WHERE status = 'ACTIVE' AND expires_at > :now}
	 * so concurrent double-refresh requests across threads or nodes cannot both succeed.
	 * If the presented token was already {@code CONSUMED}, revokes the entire token family,
	 * emits a high-severity security alert and audit entry, and returns {@link ClaimStatus#REUSE_DETECTED}.
	 */
	public ClaimResult claimForRotation(
			UUID realmId,
			UUID presentingClientId,
			String presentingClientIdentifier,
			String tokenHash,
			@Nullable String sourceIp,
			@Nullable String userAgent
	) {
		Instant now = now();
		Timestamp nowTs = Timestamp.from(now);

		ClaimDecision decision = this.txOps.execute(status -> {
			Optional<ClaimedRow> claimed = this.jdbcClient.sql("""
					UPDATE oauth2_refresh_token_history
					SET status = 'CONSUMED',
					    consumed_at = :now
					WHERE realm_id = :realmId
					  AND registered_client_id = :clientId
					  AND token_hash = :tokenHash
					  AND status = 'ACTIVE'
					  AND expires_at > :now
					RETURNING authorization_id, principal_name
					""")
					.param("realmId", realmId)
					.param("clientId", presentingClientId)
					.param("tokenHash", tokenHash)
					.param("now", nowTs)
					.query((rs, rowNum) -> new ClaimedRow(
							rs.getString("authorization_id"),
							rs.getString("principal_name")))
					.optional();

			if (claimed.isPresent()) {
				ClaimedRow row = claimed.get();
				return new ClaimDecision(ClaimStatus.CLAIMED, row.authorizationId(), row.principalName(), presentingClientId);
			}

			Optional<HistoryRow> existingOpt = this.jdbcClient.sql("""
					SELECT authorization_id, registered_client_id, principal_name, status, expires_at
					FROM oauth2_refresh_token_history
					WHERE realm_id = :realmId
					  AND token_hash = :tokenHash
					""")
					.param("realmId", realmId)
					.param("tokenHash", tokenHash)
					.query((rs, rowNum) -> new HistoryRow(
							rs.getString("authorization_id"),
							rs.getObject("registered_client_id", UUID.class),
							rs.getString("principal_name"),
							rs.getString("status"),
							rs.getTimestamp("expires_at").toInstant()))
					.optional();

			if (existingOpt.isEmpty()) {
				return new ClaimDecision(ClaimStatus.UNKNOWN, null, null, null);
			}

			HistoryRow existing = existingOpt.get();
			if ("REVOKED".equals(existing.status())) {
				return new ClaimDecision(ClaimStatus.REVOKED, existing.authorizationId(), existing.principalName(),
						existing.registeredClientId());
			}
			if ("CONSUMED".equals(existing.status())) {
				revokeFamilyInTx(realmId, existing.authorizationId());
				return new ClaimDecision(ClaimStatus.REUSE_DETECTED, existing.authorizationId(), existing.principalName(),
						existing.registeredClientId());
			}
			if (!existing.expiresAt().isAfter(now)) {
				return new ClaimDecision(ClaimStatus.EXPIRED, existing.authorizationId(), existing.principalName(),
						existing.registeredClientId());
			}
			// ACTIVE token presented by a different registered client — reject without burning the owning client's token.
			return new ClaimDecision(ClaimStatus.UNKNOWN, existing.authorizationId(), existing.principalName(),
					existing.registeredClientId());
		});

		if (decision == null) {
			return new ClaimResult(ClaimStatus.UNKNOWN, null);
		}
		if (decision.status() == ClaimStatus.REUSE_DETECTED) {
			recordReuseAlertAndAudit(
					realmId,
					decision.authorizationId(),
					decision.owningClientId(),
					presentingClientIdentifier,
					decision.principalName(),
					sourceIp,
					userAgent
			);
		}
		return new ClaimResult(decision.status(), decision.authorizationId());
	}

	/**
	 * Restores a {@code CONSUMED} token back to {@code ACTIVE} only if rotation never replaced it
	 * and the family has not been revoked (for example, when a refresh request failed scope or
	 * resource validation before issuing new tokens).
	 */
	public void releaseUnrotatedClaim(UUID realmId, String tokenHash) {
		this.txOps.executeWithoutResult(status -> this.jdbcClient.sql("""
				UPDATE oauth2_refresh_token_history h
				SET status = 'ACTIVE',
				    consumed_at = NULL
				WHERE h.realm_id = :realmId
				  AND h.token_hash = :tokenHash
				  AND h.status = 'CONSUMED'
				  AND EXISTS (
				      SELECT 1
				      FROM oauth2_authorizations a
				      WHERE a.realm_id = h.realm_id
				        AND a.id = h.authorization_id
				        AND a.refresh_token_hash = h.token_hash
				  )
				""")
				.param("realmId", realmId)
				.param("tokenHash", tokenHash)
				.update());
	}

	public boolean isFamilyRevoked(UUID realmId, String authorizationId) {
		Boolean revoked = this.jdbcClient.sql("""
				SELECT EXISTS (
				    SELECT 1
				    FROM oauth2_refresh_token_history
				    WHERE realm_id = :realmId
				      AND authorization_id = :authorizationId
				      AND status = 'REVOKED'
				)
				""")
				.param("realmId", realmId)
				.param("authorizationId", authorizationId)
				.query(Boolean.class)
				.single();
		return Boolean.TRUE.equals(revoked);
	}

	private void revokeFamilyInTx(UUID realmId, String authorizationId) {
		this.jdbcClient.sql("""
				UPDATE oauth2_refresh_token_history
				SET status = 'REVOKED'
				WHERE realm_id = :realmId
				  AND authorization_id = :authorizationId
				  AND status <> 'REVOKED'
				""")
				.param("realmId", realmId)
				.param("authorizationId", authorizationId)
				.update();

		this.jdbcClient.sql("""
				DELETE FROM oauth2_authorizations
				WHERE realm_id = :realmId
				  AND id = :authorizationId
				""")
				.param("realmId", realmId)
				.param("authorizationId", authorizationId)
				.update();
	}

	private void recordReuseAlertAndAudit(
			UUID realmId,
			@Nullable String authorizationId,
			@Nullable UUID owningClientId,
			String presentingClientIdentifier,
			@Nullable String principalName,
			@Nullable String sourceIp,
			@Nullable String userAgent
	) {
		log.warn("Refresh token reuse detected in realm {} for authorization {} (client={}, owningClientId={})",
				realmId, authorizationId, presentingClientIdentifier, owningClientId);

		Map<String, Object> metadata = new LinkedHashMap<>();
		if (authorizationId != null) {
			metadata.put("authorizationId", authorizationId);
		}
		metadata.put("clientId", presentingClientIdentifier);
		if (owningClientId != null) {
			metadata.put("owningClientId", owningClientId.toString());
		}
		if (principalName != null) {
			metadata.put("principalName", principalName);
		}
		String metadataJson = serializeMetadata(metadata);

		this.securityEventRecorder.recordOrBumpAlert(
				realmId,
				ALERT_TYPE_REFRESH_TOKEN_REUSE,
				SecurityAlertSeverity.HIGH,
				"Refresh token reuse detected",
				"A previously rotated refresh token was reused; the entire token family was revoked.",
				principalName,
				sourceIp,
				presentingClientIdentifier,
				metadataJson
		);

		String details = "clientId=" + presentingClientIdentifier
				+ (owningClientId != null ? ", owningClientId=" + owningClientId : "")
				+ (principalName != null ? ", principal=" + principalName : "");
		this.auditLogService.record(
				realmId,
				null,
				principalName,
				AuditAction.REFRESH_TOKEN_REUSE_DETECTED,
				"OAUTH2_AUTHORIZATION",
				authorizationId,
				sourceIp,
				userAgent,
				details
		);
	}

	private static String serializeMetadata(Map<String, Object> metadata) {
		try {
			return JSON_MAPPER.writeValueAsString(metadata);
		}
		catch (RuntimeException ex) {
			return "{}";
		}
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	public enum ClaimStatus {
		CLAIMED,
		REUSE_DETECTED,
		REVOKED,
		EXPIRED,
		UNKNOWN
	}

	public record ClaimResult(ClaimStatus status, @Nullable String authorizationId) {
	}

	private record ClaimedRow(String authorizationId, String principalName) {
	}

	private record HistoryRow(
			String authorizationId,
			UUID registeredClientId,
			String principalName,
			String status,
			Instant expiresAt
	) {
	}

	private record ClaimDecision(
			ClaimStatus status,
			@Nullable String authorizationId,
			@Nullable String principalName,
			@Nullable UUID owningClientId
	) {
	}

}
