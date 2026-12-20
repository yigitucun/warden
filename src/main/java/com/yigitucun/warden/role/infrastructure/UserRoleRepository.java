package com.yigitucun.warden.role.infrastructure;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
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

	public void assign(UUID realmId, UUID userId, UUID roleId, Instant assignedAt) {
		this.jdbcClient.sql("""
				INSERT INTO user_roles (user_id, role_id, realm_id, assigned_at)
				VALUES (:userId, :roleId, :realmId, :assignedAt)
				ON CONFLICT (user_id, role_id) DO NOTHING
				""")
				.param("userId", userId)
				.param("roleId", roleId)
				.param("realmId", realmId)
				.param("assignedAt", Timestamp.from(assignedAt))
				.update();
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
				.query((rs, rowNum) -> new Role(
						rs.getObject("id", UUID.class),
						rs.getObject("realm_id", UUID.class),
						rs.getString("name"),
						rs.getString("description"),
						rs.getTimestamp("created_at").toInstant()
				))
				.list();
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

}
