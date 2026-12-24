package com.yigitucun.warden.role.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.role.domain.Role;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserRoleRepository {

	private final JdbcClient jdbcClient;

	public UserRoleRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public boolean assign(UUID realmId, UUID userId, UUID roleId, Instant assignedAt) {
		return this.jdbcClient.sql("""
				INSERT INTO user_roles (user_id, role_id, realm_id, assigned_at)
				VALUES (:userId, :roleId, :realmId, :assignedAt)
				ON CONFLICT (user_id, role_id) DO NOTHING
				""")
				.param("userId", userId)
				.param("roleId", roleId)
				.param("realmId", realmId)
				.param("assignedAt", Timestamp.from(assignedAt))
				.update() > 0;
	}

	public void unassign(UUID realmId, UUID userId, UUID roleId) {
		this.jdbcClient.sql("""
				DELETE FROM user_roles
				WHERE realm_id = :realmId AND user_id = :userId AND role_id = :roleId
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("roleId", roleId)
				.update();
	}

	public List<Role> findRolesByRealmIdAndUserId(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT r.id, r.realm_id, r.name, r.description, r.created_at
				FROM roles r
				INNER JOIN user_roles ur ON ur.role_id = r.id AND ur.realm_id = r.realm_id
				WHERE ur.realm_id = :realmId AND ur.user_id = :userId
				ORDER BY r.name ASC
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query(this::mapRoleRow)
				.list();
	}

	public List<Role> findRolesPageByRealmIdAndUserId(
			UUID realmId,
			UUID userId,
			String searchQuery,
			int limit,
			int offset
	) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT r.id, r.realm_id, r.name, r.description, r.created_at
					FROM roles r
					INNER JOIN user_roles ur ON ur.role_id = r.id AND ur.realm_id = r.realm_id
					WHERE ur.realm_id = :realmId AND ur.user_id = :userId
					  AND (LOWER(r.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(r.description, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY r.name ASC, r.id ASC
					LIMIT :limit OFFSET :offset
					""")
					.param("realmId", realmId)
					.param("userId", userId)
					.param("pattern", pattern)
					.param("limit", limit)
					.param("offset", offset)
					.query(this::mapRoleRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT r.id, r.realm_id, r.name, r.description, r.created_at
				FROM roles r
				INNER JOIN user_roles ur ON ur.role_id = r.id AND ur.realm_id = r.realm_id
				WHERE ur.realm_id = :realmId AND ur.user_id = :userId
				ORDER BY r.name ASC, r.id ASC
				LIMIT :limit OFFSET :offset
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("limit", limit)
				.param("offset", offset)
				.query(this::mapRoleRow)
				.list();
	}

	public long countRolesByRealmIdAndUserId(UUID realmId, UUID userId, String searchQuery) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT COUNT(*)
					FROM roles r
					INNER JOIN user_roles ur ON ur.role_id = r.id AND ur.realm_id = r.realm_id
					WHERE ur.realm_id = :realmId AND ur.user_id = :userId
					  AND (LOWER(r.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(r.description, '')) LIKE :pattern ESCAPE '\\')
					""")
					.param("realmId", realmId)
					.param("userId", userId)
					.param("pattern", pattern)
					.query(Long.class)
					.single();
		}
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM roles r
				INNER JOIN user_roles ur ON ur.role_id = r.id AND ur.realm_id = r.realm_id
				WHERE ur.realm_id = :realmId AND ur.user_id = :userId
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query(Long.class)
				.single();
	}

	public List<Role> findRoleCandidatesByRealmIdAndUserId(UUID realmId, UUID userId, String searchQuery, int limit) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT r.id, r.realm_id, r.name, r.description, r.created_at
					FROM roles r
					WHERE r.realm_id = :realmId
					  AND NOT EXISTS (
					      SELECT 1
					      FROM user_roles ur
					      WHERE ur.realm_id = r.realm_id
					        AND ur.user_id = :userId
					        AND ur.role_id = r.id
					  )
					  AND (LOWER(r.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(r.description, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY r.name ASC, r.id ASC
					LIMIT :limit
					""")
					.param("realmId", realmId)
					.param("userId", userId)
					.param("pattern", pattern)
					.param("limit", limit)
					.query(this::mapRoleRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT r.id, r.realm_id, r.name, r.description, r.created_at
				FROM roles r
				WHERE r.realm_id = :realmId
				  AND NOT EXISTS (
				      SELECT 1
				      FROM user_roles ur
				      WHERE ur.realm_id = r.realm_id
				        AND ur.user_id = :userId
				        AND ur.role_id = r.id
				  )
				ORDER BY r.name ASC, r.id ASC
				LIMIT :limit
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("limit", limit)
				.query(this::mapRoleRow)
				.list();
	}

	public Set<UUID> findAssignedRoleIdsIn(UUID realmId, UUID userId, Collection<UUID> roleIds) {
		if (roleIds == null || roleIds.isEmpty()) {
			return Set.of();
		}
		List<UUID> matched = this.jdbcClient.sql("""
				SELECT ur.role_id
				FROM user_roles ur
				WHERE ur.realm_id = :realmId
				  AND ur.user_id = :userId
				  AND ur.role_id IN (:roleIds)
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("roleIds", roleIds)
				.query(UUID.class)
				.list();
		return Set.copyOf(new HashSet<>(matched));
	}

	public boolean hasAnyUserWithRole(UUID realmId, UUID roleId) {
		Boolean exists = this.jdbcClient.sql("""
				SELECT EXISTS (
					SELECT 1
					FROM user_roles
					WHERE realm_id = :realmId AND role_id = :roleId
				)
				""")
				.param("realmId", realmId)
				.param("roleId", roleId)
				.query(Boolean.class)
				.single();
		return Boolean.TRUE.equals(exists);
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
