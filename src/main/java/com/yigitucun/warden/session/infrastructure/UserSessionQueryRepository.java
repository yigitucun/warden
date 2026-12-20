package com.yigitucun.warden.session.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.session.domain.UserSession;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserSessionQueryRepository {

	private final JdbcClient jdbcClient;

	public UserSessionQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public List<UserSession> findActiveByRealm(UUID realmId, String searchQuery, int limit, int offset) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT s.id, s.realm_id, s.user_id, s.session_id, s.ip_address, s.user_agent,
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
				SELECT id, realm_id, user_id, session_id, ip_address, user_agent,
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
				rs.getString("ip_address"),
				rs.getString("user_agent"),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("last_accessed_at").toInstant(),
				revokedAt != null ? revokedAt.toInstant() : null
		);
	}

}
