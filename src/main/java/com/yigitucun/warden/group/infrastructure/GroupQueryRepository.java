package com.yigitucun.warden.group.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.group.application.GroupSummary;
import com.yigitucun.warden.group.domain.Group;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class GroupQueryRepository {

	private final JdbcClient jdbcClient;

	public GroupQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public List<GroupSummary> findSummariesByRealm(UUID realmId, String searchQuery) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT g.id, g.realm_id, g.name, g.description, g.created_at, g.updated_at,
					       (SELECT COUNT(*)
					        FROM user_groups ug
					        INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
					        WHERE ug.realm_id = g.realm_id AND ug.group_id = g.id) AS member_count,
					       (SELECT COUNT(*)
					        FROM group_roles gr
					        INNER JOIN roles r ON r.id = gr.role_id AND r.realm_id = gr.realm_id
					        WHERE gr.realm_id = g.realm_id AND gr.group_id = g.id) AS role_count
					FROM groups g
					WHERE g.realm_id = :realmId
					  AND (LOWER(g.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(g.description, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY g.name ASC
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.query(this::mapSummaryRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT g.id, g.realm_id, g.name, g.description, g.created_at, g.updated_at,
				       (SELECT COUNT(*)
				        FROM user_groups ug
				        INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
				        WHERE ug.realm_id = g.realm_id AND ug.group_id = g.id) AS member_count,
				       (SELECT COUNT(*)
				        FROM group_roles gr
				        INNER JOIN roles r ON r.id = gr.role_id AND r.realm_id = gr.realm_id
				        WHERE gr.realm_id = g.realm_id AND gr.group_id = g.id) AS role_count
				FROM groups g
				WHERE g.realm_id = :realmId
				ORDER BY g.name ASC
				""")
				.param("realmId", realmId)
				.query(this::mapSummaryRow)
				.list();
	}

	public void addMember(UUID realmId, UUID groupId, UUID userId) {
		this.jdbcClient.sql("""
				INSERT INTO user_groups (realm_id, user_id, group_id)
				VALUES (:realmId, :userId, :groupId)
				ON CONFLICT (user_id, group_id) DO NOTHING
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("groupId", groupId)
				.update();
	}

	public void removeMember(UUID realmId, UUID groupId, UUID userId) {
		this.jdbcClient.sql("""
				DELETE FROM user_groups
				WHERE realm_id = :realmId AND group_id = :groupId AND user_id = :userId
				""")
				.param("realmId", realmId)
				.param("groupId", groupId)
				.param("userId", userId)
				.update();
	}

	public List<UUID> findMemberIdsByRealmAndGroup(UUID realmId, UUID groupId) {
		return this.jdbcClient.sql("""
				SELECT ug.user_id
				FROM user_groups ug
				INNER JOIN groups g ON g.id = ug.group_id
				INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = g.realm_id
				WHERE g.realm_id = :realmId AND g.id = :groupId
				ORDER BY u.username ASC
				""")
				.param("realmId", realmId)
				.param("groupId", groupId)
				.query(UUID.class)
				.list();
	}

	public List<Group> findGroupsByRealmAndUser(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT g.id, g.realm_id, g.name, g.description, g.created_at, g.updated_at
				FROM groups g
				INNER JOIN user_groups ug ON ug.group_id = g.id
				INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = g.realm_id
				WHERE g.realm_id = :realmId AND ug.user_id = :userId
				ORDER BY g.name ASC
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query(this::mapGroupRow)
				.list();
	}

	public void addRole(UUID realmId, UUID groupId, UUID roleId) {
		this.jdbcClient.sql("""
				INSERT INTO group_roles (realm_id, group_id, role_id)
				VALUES (:realmId, :groupId, :roleId)
				ON CONFLICT (group_id, role_id) DO NOTHING
				""")
				.param("realmId", realmId)
				.param("groupId", groupId)
				.param("roleId", roleId)
				.update();
	}

	public void removeRole(UUID realmId, UUID groupId, UUID roleId) {
		this.jdbcClient.sql("""
				DELETE FROM group_roles
				WHERE realm_id = :realmId AND group_id = :groupId AND role_id = :roleId
				""")
				.param("realmId", realmId)
				.param("groupId", groupId)
				.param("roleId", roleId)
				.update();
	}

	public List<UUID> findRoleIdsByRealmAndGroup(UUID realmId, UUID groupId) {
		return this.jdbcClient.sql("""
				SELECT gr.role_id
				FROM group_roles gr
				INNER JOIN groups g ON g.id = gr.group_id
				INNER JOIN roles r ON r.id = gr.role_id AND r.realm_id = g.realm_id
				WHERE g.realm_id = :realmId AND g.id = :groupId
				ORDER BY r.name ASC
				""")
				.param("realmId", realmId)
				.param("groupId", groupId)
				.query(UUID.class)
				.list();
	}

	public List<InheritedRoleGroupRow> findInheritedRoleGroupRowsByRealmAndUser(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT gr.role_id, g.name AS group_name
				FROM user_groups ug
				INNER JOIN groups g ON g.id = ug.group_id
				INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = g.realm_id
				INNER JOIN group_roles gr ON gr.group_id = g.id
				INNER JOIN roles r ON r.id = gr.role_id AND r.realm_id = g.realm_id
				WHERE g.realm_id = :realmId AND ug.user_id = :userId
				ORDER BY r.name ASC, g.name ASC
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query((rs, rowNum) -> new InheritedRoleGroupRow(
						rs.getObject("role_id", UUID.class),
						rs.getString("group_name")
				))
				.list();
	}

	private GroupSummary mapSummaryRow(ResultSet rs, int rowNum) throws SQLException {
		return new GroupSummary(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getString("name"),
				rs.getString("description"),
				rs.getLong("member_count"),
				rs.getLong("role_count"),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("updated_at").toInstant()
		);
	}

	private Group mapGroupRow(ResultSet rs, int rowNum) throws SQLException {
		return new Group(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getString("name"),
				rs.getString("description"),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("updated_at").toInstant()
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

	public record InheritedRoleGroupRow(UUID roleId, String groupName) {
	}

}
