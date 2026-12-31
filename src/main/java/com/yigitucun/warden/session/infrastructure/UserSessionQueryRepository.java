package com.yigitucun.warden.session.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.session.domain.UserSession;
import org.jspecify.annotations.Nullable;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserSessionQueryRepository {

	private final JdbcClient jdbcClient;

	public UserSessionQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public UserSession upsertSession(
			UUID realmId,
			UUID userId,
			String sessionId,
			String ipAddress,
			String userAgent,
			Instant now
	) {
		Timestamp ts = Timestamp.from(now);
		String oidcSid = UserSession.generateOidcSid();
		return this.jdbcClient.sql("""
				INSERT INTO user_sessions (realm_id, user_id, session_id, oidc_sid, ip_address, user_agent, created_at, last_accessed_at)
				VALUES (:realmId, :userId, :sessionId, :oidcSid, :ipAddress, :userAgent, :now, :now)
				ON CONFLICT (session_id) DO UPDATE
				SET last_accessed_at = EXCLUDED.last_accessed_at
				RETURNING id, realm_id, user_id, session_id, oidc_sid, ip_address, user_agent, created_at, last_accessed_at, revoked_at
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("sessionId", sessionId)
				.param("oidcSid", oidcSid)
				.param("ipAddress", ipAddress)
				.param("userAgent", userAgent)
				.param("now", ts)
				.query(this::mapRow)
				.single();
	}

	public record SessionValidationRow(
			UUID realmId,
			UUID userId,
			Instant lastAccessedAt,
			@Nullable Instant revokedAt,
			boolean userEnabled
	) {
	}

	/**
	 * Fetches session tracking state joined with the owning user in a single query for fail-closed
	 * revocation checks. Returns empty when either the {@code user_sessions} row or {@code users}
	 * row no longer exists.
	 */
	public Optional<SessionValidationRow> findSessionValidation(String sessionId) {
		return this.jdbcClient.sql("""
				SELECT s.realm_id, s.user_id, s.last_accessed_at, s.revoked_at, u.enabled AS user_enabled
				FROM user_sessions s
				INNER JOIN users u ON u.realm_id = s.realm_id AND u.id = s.user_id
				WHERE s.session_id = :sessionId
				""")
				.param("sessionId", sessionId)
				.query((rs, rowNum) -> {
					Timestamp revokedAt = rs.getTimestamp("revoked_at");
					return new SessionValidationRow(
							rs.getObject("realm_id", UUID.class),
							rs.getObject("user_id", UUID.class),
							rs.getTimestamp("last_accessed_at").toInstant(),
							revokedAt != null ? revokedAt.toInstant() : null,
							rs.getBoolean("user_enabled")
					);
				})
				.optional();
	}

	public java.util.Optional<String> findActiveOidcSid(UUID realmId, String sessionId) {
		return this.jdbcClient.sql("""
				SELECT oidc_sid
				FROM user_sessions
				WHERE realm_id = :realmId
				  AND session_id = :sessionId
				  AND revoked_at IS NULL
				""")
				.param("realmId", realmId)
				.param("sessionId", sessionId)
				.query(String.class)
				.optional();
	}

	public int touchIfStale(UUID realmId, String sessionId, Instant now, Instant staleCutoff) {
		return this.jdbcClient.sql("""
				UPDATE user_sessions
				SET last_accessed_at = :now
				WHERE realm_id = :realmId
				  AND session_id = :sessionId
				  AND revoked_at IS NULL
				  AND last_accessed_at <= :staleCutoff
				""")
				.param("now", Timestamp.from(now))
				.param("realmId", realmId)
				.param("sessionId", sessionId)
				.param("staleCutoff", Timestamp.from(staleCutoff))
				.update();
	}

	public List<String> revokeAllActiveForUserReturningOidcSids(UUID realmId, UUID userId, Instant revokedAt) {
		return this.jdbcClient.sql("""
				UPDATE user_sessions
				SET revoked_at = :revokedAt
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND revoked_at IS NULL
				RETURNING oidc_sid
				""")
				.param("revokedAt", Timestamp.from(revokedAt))
				.param("realmId", realmId)
				.param("userId", userId)
				.query(String.class)
				.list();
	}

	public int revokeAllActiveForUser(UUID realmId, UUID userId, Instant revokedAt) {
		return revokeAllActiveForUserReturningOidcSids(realmId, userId, revokedAt).size();
	}

	public List<String> revokeOtherActiveForUserReturningOidcSids(
			UUID realmId,
			UUID userId,
			String keepSessionId,
			Instant revokedAt
	) {
		if (keepSessionId == null) {
			return revokeAllActiveForUserReturningOidcSids(realmId, userId, revokedAt);
		}
		return this.jdbcClient.sql("""
				UPDATE user_sessions
				SET revoked_at = :revokedAt
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND revoked_at IS NULL
				  AND session_id <> :keepSessionId
				RETURNING oidc_sid
				""")
				.param("revokedAt", Timestamp.from(revokedAt))
				.param("realmId", realmId)
				.param("userId", userId)
				.param("keepSessionId", keepSessionId)
				.query(String.class)
				.list();
	}

	public int revokeOtherActiveForUser(UUID realmId, UUID userId, String keepSessionId, Instant revokedAt) {
		return revokeOtherActiveForUserReturningOidcSids(realmId, userId, keepSessionId, revokedAt).size();
	}

	public int deleteSpringSessionBySessionId(String sessionId) {
		if (sessionId == null || sessionId.isBlank()) {
			return 0;
		}
		return this.jdbcClient.sql("DELETE FROM SPRING_SESSION WHERE SESSION_ID = :sessionId")
				.param("sessionId", sessionId)
				.update();
	}

	public int deleteRevokedSpringSessionsForUser(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				DELETE FROM SPRING_SESSION
				WHERE SESSION_ID IN (
				    SELECT session_id
				    FROM user_sessions
				    WHERE realm_id = :realmId
				      AND user_id = :userId
				      AND revoked_at IS NOT NULL
				)
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.update();
	}

	public List<UserSession> findActiveByUser(UUID realmId, UUID userId, int limit) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, user_id, session_id, oidc_sid, ip_address, user_agent,
				       created_at, last_accessed_at, revoked_at
				FROM user_sessions
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND revoked_at IS NULL
				ORDER BY created_at DESC, id DESC
				LIMIT :limit
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("limit", limit)
				.query(this::mapRow)
				.list();
	}

	public List<UserSession> findActiveByRealm(UUID realmId, String searchQuery, int limit, int offset) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT s.id, s.realm_id, s.user_id, s.session_id, s.oidc_sid, s.ip_address, s.user_agent,
					       s.created_at, s.last_accessed_at, s.revoked_at
					FROM user_sessions s
					LEFT JOIN users u ON u.realm_id = s.realm_id AND u.id = s.user_id
					WHERE s.realm_id = :realmId
					  AND s.revoked_at IS NULL
					  AND (LOWER(COALESCE(u.username, '')) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(s.ip_address, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY s.created_at DESC, s.id DESC
					LIMIT :limit OFFSET :offset
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.param("limit", limit)
					.param("offset", offset)
					.query(this::mapRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT id, realm_id, user_id, session_id, oidc_sid, ip_address, user_agent,
				       created_at, last_accessed_at, revoked_at
				FROM user_sessions
				WHERE realm_id = :realmId AND revoked_at IS NULL
				ORDER BY created_at DESC, id DESC
				LIMIT :limit OFFSET :offset
				""")
				.param("realmId", realmId)
				.param("limit", limit)
				.param("offset", offset)
				.query(this::mapRow)
				.list();
	}

	public long countActiveByRealm(UUID realmId, String searchQuery) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT COUNT(*)
					FROM user_sessions s
					LEFT JOIN users u ON u.realm_id = s.realm_id AND u.id = s.user_id
					WHERE s.realm_id = :realmId
					  AND s.revoked_at IS NULL
					  AND (LOWER(COALESCE(u.username, '')) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(s.ip_address, '')) LIKE :pattern ESCAPE '\\')
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.query(Long.class)
					.single();
		}
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM user_sessions
				WHERE realm_id = :realmId AND revoked_at IS NULL
				""")
				.param("realmId", realmId)
				.query(Long.class)
				.single();
	}

	private static String toLikePattern(String searchQuery) {
		if (searchQuery == null || searchQuery.isBlank()) {
			return null;
		}
		String escaped = searchQuery.trim().toLowerCase(Locale.ROOT)
				.replace("\\", "\\\\")
				.replace("%", "\\%")
				.replace("_", "\\_");
		return "%" + escaped + "%";
	}

	private UserSession mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp revokedAt = rs.getTimestamp("revoked_at");
		return new UserSession(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getObject("user_id", UUID.class),
				rs.getString("session_id"),
				rs.getString("oidc_sid"),
				rs.getString("ip_address"),
				rs.getString("user_agent"),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("last_accessed_at").toInstant(),
				revokedAt != null ? revokedAt.toInstant() : null
		);
	}

}
