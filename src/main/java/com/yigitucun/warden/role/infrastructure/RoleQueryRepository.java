package com.yigitucun.warden.role.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.role.domain.Role;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class RoleQueryRepository {

	private final JdbcClient jdbcClient;

	public RoleQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public List<Role> findPageByRealm(UUID realmId, String searchQuery, int limit, int offset) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT r.id, r.realm_id, r.name, r.description, r.created_at
					FROM roles r
					WHERE r.realm_id = :realmId
					  AND (LOWER(r.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(r.description, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY r.name ASC, r.id ASC
					LIMIT :limit OFFSET :offset
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.param("limit", limit)
					.param("offset", offset)
					.query(this::mapRoleRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT r.id, r.realm_id, r.name, r.description, r.created_at
				FROM roles r
				WHERE r.realm_id = :realmId
				ORDER BY r.name ASC, r.id ASC
				LIMIT :limit OFFSET :offset
				""")
				.param("realmId", realmId)
				.param("limit", limit)
				.param("offset", offset)
				.query(this::mapRoleRow)
				.list();
	}

	public long countByRealm(UUID realmId, String searchQuery) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT COUNT(*)
					FROM roles r
					WHERE r.realm_id = :realmId
					  AND (LOWER(r.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(r.description, '')) LIKE :pattern ESCAPE '\\')
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.query(Long.class)
					.single();
		}
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM roles r
				WHERE r.realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(Long.class)
				.single();
	}

	private Role mapRoleRow(ResultSet rs, int rowNum) throws SQLException {
		return new Role(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getString("name"),
				rs.getString("description"),
				rs.getTimestamp("created_at").toInstant()
		);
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

}
