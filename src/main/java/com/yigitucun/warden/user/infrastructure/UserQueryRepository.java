package com.yigitucun.warden.user.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.user.domain.User;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserQueryRepository {

	private final JdbcClient jdbcClient;

	public UserQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public List<User> findByRealm(UUID realmId, String searchQuery, int limit, int offset) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT id, realm_id, username, email, first_name, last_name,
					       enabled, email_verified, failed_login_attempts, locked_until,
					       created_at, updated_at
					FROM users
					WHERE realm_id = :realmId
					  AND (LOWER(username) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(email, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY created_at DESC, id DESC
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
				SELECT id, realm_id, username, email, first_name, last_name,
				       enabled, email_verified, failed_login_attempts, locked_until,
				       created_at, updated_at
				FROM users
				WHERE realm_id = :realmId
				ORDER BY created_at DESC, id DESC
				LIMIT :limit OFFSET :offset
				""")
				.param("realmId", realmId)
				.param("limit", limit)
				.param("offset", offset)
				.query(this::mapRow)
				.list();
	}

	public long countByRealm(UUID realmId, String searchQuery) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT COUNT(*)
					FROM users
					WHERE realm_id = :realmId
					  AND (LOWER(username) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(email, '')) LIKE :pattern ESCAPE '\\')
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.query(Long.class)
					.single();
		}
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM users
				WHERE realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(Long.class)
				.single();
	}

	public List<User> findByRealmIdAndIdIn(UUID realmId, Collection<UUID> userIds) {
		if (userIds == null || userIds.isEmpty()) {
			return List.of();
		}
		return this.jdbcClient.sql("""
				SELECT id, realm_id, username, email, first_name, last_name,
				       enabled, email_verified, failed_login_attempts, locked_until,
				       created_at, updated_at
				FROM users
				WHERE realm_id = :realmId AND id IN (:userIds)
				""")
				.param("realmId", realmId)
				.param("userIds", userIds)
				.query(this::mapRow)
				.list();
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

	private User mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp lockedUntil = rs.getTimestamp("locked_until");
		return new User(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getString("username"),
				rs.getString("email"),
				rs.getString("first_name"),
				rs.getString("last_name"),
				rs.getBoolean("enabled"),
				rs.getBoolean("email_verified"),
				rs.getInt("failed_login_attempts"),
				lockedUntil != null ? lockedUntil.toInstant() : null,
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("updated_at").toInstant()
		);
	}

}
