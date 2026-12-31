package com.yigitucun.warden.group.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.group.application.GroupSummary;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.domain.User;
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
					WITH filtered_groups AS (
					    SELECT g.id, g.realm_id, g.name, g.description, g.created_at, g.updated_at
					    FROM groups g
					    WHERE g.realm_id = :realmId
					      AND (LOWER(g.name) LIKE :pattern ESCAPE '\\'
					           OR LOWER(COALESCE(g.description, '')) LIKE :pattern ESCAPE '\\')
					),
					member_counts AS (
					    SELECT ug.group_id, COUNT(*) AS member_count
					    FROM user_groups ug
					    INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
					    WHERE ug.realm_id = :realmId
					      AND ug.group_id IN (SELECT id FROM filtered_groups)
					    GROUP BY ug.group_id
					),
					role_counts AS (
					    SELECT gr.group_id, COUNT(*) AS role_count
					    FROM group_roles gr
					    INNER JOIN roles r ON r.id = gr.role_id AND r.realm_id = gr.realm_id
					    WHERE gr.realm_id = :realmId
					      AND gr.group_id IN (SELECT id FROM filtered_groups)
					    GROUP BY gr.group_id
					)
					SELECT fg.id, fg.realm_id, fg.name, fg.description, fg.created_at, fg.updated_at,
					       COALESCE(mc.member_count, 0) AS member_count,
					       COALESCE(rc.role_count, 0) AS role_count
					FROM filtered_groups fg
					LEFT JOIN member_counts mc ON mc.group_id = fg.id
					LEFT JOIN role_counts rc ON rc.group_id = fg.id
					ORDER BY fg.name ASC, fg.id ASC
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.query(this::mapSummaryRow)
					.list();
		}
		return this.jdbcClient.sql("""
				WITH member_counts AS (
				    SELECT ug.group_id, COUNT(*) AS member_count
				    FROM user_groups ug
				    INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
				    WHERE ug.realm_id = :realmId
				    GROUP BY ug.group_id
				),
				role_counts AS (
				    SELECT gr.group_id, COUNT(*) AS role_count
				    FROM group_roles gr
				    INNER JOIN roles r ON r.id = gr.role_id AND r.realm_id = gr.realm_id
				    WHERE gr.realm_id = :realmId
				    GROUP BY gr.group_id
				)
				SELECT g.id, g.realm_id, g.name, g.description, g.created_at, g.updated_at,
				       COALESCE(mc.member_count, 0) AS member_count,
				       COALESCE(rc.role_count, 0) AS role_count
				FROM groups g
				LEFT JOIN member_counts mc ON mc.group_id = g.id
				LEFT JOIN role_counts rc ON rc.group_id = g.id
				WHERE g.realm_id = :realmId
				ORDER BY g.name ASC, g.id ASC
				""")
				.param("realmId", realmId)
				.query(this::mapSummaryRow)
				.list();
	}

	public List<GroupSummary> findSummariesPageByRealm(UUID realmId, String searchQuery, int limit, int offset) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					WITH paged_groups AS (
					    SELECT g.id, g.realm_id, g.name, g.description, g.created_at, g.updated_at
					    FROM groups g
					    WHERE g.realm_id = :realmId
					      AND (LOWER(g.name) LIKE :pattern ESCAPE '\\'
					           OR LOWER(COALESCE(g.description, '')) LIKE :pattern ESCAPE '\\')
					    ORDER BY g.name ASC, g.id ASC
					    LIMIT :limit OFFSET :offset
					),
					member_counts AS (
					    SELECT ug.group_id, COUNT(*) AS member_count
					    FROM user_groups ug
					    INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
					    WHERE ug.realm_id = :realmId
					      AND ug.group_id IN (SELECT id FROM paged_groups)
					    GROUP BY ug.group_id
					),
					role_counts AS (
					    SELECT gr.group_id, COUNT(*) AS role_count
					    FROM group_roles gr
					    INNER JOIN roles r ON r.id = gr.role_id AND r.realm_id = gr.realm_id
					    WHERE gr.realm_id = :realmId
					      AND gr.group_id IN (SELECT id FROM paged_groups)
					    GROUP BY gr.group_id
					)
					SELECT pg.id, pg.realm_id, pg.name, pg.description, pg.created_at, pg.updated_at,
					       COALESCE(mc.member_count, 0) AS member_count,
					       COALESCE(rc.role_count, 0) AS role_count
					FROM paged_groups pg
					LEFT JOIN member_counts mc ON mc.group_id = pg.id
					LEFT JOIN role_counts rc ON rc.group_id = pg.id
					ORDER BY pg.name ASC, pg.id ASC
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.param("limit", limit)
					.param("offset", offset)
					.query(this::mapSummaryRow)
					.list();
		}
		return this.jdbcClient.sql("""
				WITH paged_groups AS (
				    SELECT g.id, g.realm_id, g.name, g.description, g.created_at, g.updated_at
				    FROM groups g
				    WHERE g.realm_id = :realmId
				    ORDER BY g.name ASC, g.id ASC
				    LIMIT :limit OFFSET :offset
				),
				member_counts AS (
				    SELECT ug.group_id, COUNT(*) AS member_count
				    FROM user_groups ug
				    INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
				    WHERE ug.realm_id = :realmId
				      AND ug.group_id IN (SELECT id FROM paged_groups)
				    GROUP BY ug.group_id
				),
				role_counts AS (
				    SELECT gr.group_id, COUNT(*) AS role_count
				    FROM group_roles gr
				    INNER JOIN roles r ON r.id = gr.role_id AND r.realm_id = gr.realm_id
				    WHERE gr.realm_id = :realmId
				      AND gr.group_id IN (SELECT id FROM paged_groups)
				    GROUP BY gr.group_id
				)
				SELECT pg.id, pg.realm_id, pg.name, pg.description, pg.created_at, pg.updated_at,
				       COALESCE(mc.member_count, 0) AS member_count,
				       COALESCE(rc.role_count, 0) AS role_count
				FROM paged_groups pg
				LEFT JOIN member_counts mc ON mc.group_id = pg.id
				LEFT JOIN role_counts rc ON rc.group_id = pg.id
				ORDER BY pg.name ASC, pg.id ASC
				""")
				.param("realmId", realmId)
				.param("limit", limit)
				.param("offset", offset)
				.query(this::mapSummaryRow)
				.list();
	}

	public long countByRealm(UUID realmId, String searchQuery) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT COUNT(*)
					FROM groups g
					WHERE g.realm_id = :realmId
					  AND (LOWER(g.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(g.description, '')) LIKE :pattern ESCAPE '\\')
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.query(Long.class)
					.single();
		}
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM groups g
				WHERE g.realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(Long.class)
				.single();
	}

	public boolean addMember(UUID realmId, UUID groupId, UUID userId) {
		return this.jdbcClient.sql("""
				INSERT INTO user_groups (realm_id, user_id, group_id)
				VALUES (:realmId, :userId, :groupId)
				ON CONFLICT (user_id, group_id) DO NOTHING
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("groupId", groupId)
				.update() > 0;
	}

	public void removeMember(UUID realmId, UUID groupId, UUID userId) {
		removeMemberIfPresent(realmId, groupId, userId);
	}

	public boolean removeMemberIfPresent(UUID realmId, UUID groupId, UUID userId) {
		return this.jdbcClient.sql("""
				DELETE FROM user_groups
				WHERE realm_id = :realmId AND group_id = :groupId AND user_id = :userId
				""")
				.param("realmId", realmId)
				.param("groupId", groupId)
				.param("userId", userId)
				.update() > 0;
	}

	public boolean existsByRealmIdAndNameIgnoreCase(UUID realmId, String name, UUID excludeGroupId) {
		if (excludeGroupId != null) {
			return this.jdbcClient.sql("""
					SELECT 1
					FROM groups
					WHERE realm_id = :realmId
					  AND LOWER(name) = LOWER(:name)
					  AND id <> :excludeGroupId
					LIMIT 1
					""")
					.param("realmId", realmId)
					.param("name", name)
					.param("excludeGroupId", excludeGroupId)
					.query(Integer.class)
					.optional()
					.isPresent();
		}
		return this.jdbcClient.sql("""
				SELECT 1
				FROM groups
				WHERE realm_id = :realmId
				  AND LOWER(name) = LOWER(:name)
				LIMIT 1
				""")
				.param("realmId", realmId)
				.param("name", name)
				.query(Integer.class)
				.optional()
				.isPresent();
	}

	public boolean existsByRealmIdAndScimExternalId(UUID realmId, String scimExternalId, UUID excludeGroupId) {
		if (excludeGroupId != null) {
			return this.jdbcClient.sql("""
					SELECT 1
					FROM groups
					WHERE realm_id = :realmId
					  AND scim_external_id = :scimExternalId
					  AND id <> :excludeGroupId
					LIMIT 1
					""")
					.param("realmId", realmId)
					.param("scimExternalId", scimExternalId)
					.param("excludeGroupId", excludeGroupId)
					.query(Integer.class)
					.optional()
					.isPresent();
		}
		return this.jdbcClient.sql("""
				SELECT 1
				FROM groups
				WHERE realm_id = :realmId
				  AND scim_external_id = :scimExternalId
				LIMIT 1
				""")
				.param("realmId", realmId)
				.param("scimExternalId", scimExternalId)
				.query(Integer.class)
				.optional()
				.isPresent();
	}

	public List<User> findMembersByRealmAndGroup(UUID realmId, UUID groupId) {
		return this.jdbcClient.sql("""
				SELECT u.id, u.realm_id, u.username, u.email, u.first_name, u.last_name,
				       u.enabled, u.email_verified, u.failed_login_attempts, u.locked_until,
				       u.created_at, u.updated_at
				FROM user_groups ug
				INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
				WHERE ug.realm_id = :realmId AND ug.group_id = :groupId
				ORDER BY u.username ASC, u.id ASC
				""")
				.param("realmId", realmId)
				.param("groupId", groupId)
				.query(this::mapUserRow)
				.list();
	}

	public List<User> findMembersPageByRealmAndGroup(
			UUID realmId,
			UUID groupId,
			String searchQuery,
			int limit,
			int offset
	) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT u.id, u.realm_id, u.username, u.email, u.first_name, u.last_name,
					       u.enabled, u.email_verified, u.failed_login_attempts, u.locked_until,
					       u.created_at, u.updated_at
					FROM user_groups ug
					INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
					WHERE ug.realm_id = :realmId AND ug.group_id = :groupId
					  AND (LOWER(u.username) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(u.email, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY u.username ASC, u.id ASC
					LIMIT :limit OFFSET :offset
					""")
					.param("realmId", realmId)
					.param("groupId", groupId)
					.param("pattern", pattern)
					.param("limit", limit)
					.param("offset", offset)
					.query(this::mapUserRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT u.id, u.realm_id, u.username, u.email, u.first_name, u.last_name,
				       u.enabled, u.email_verified, u.failed_login_attempts, u.locked_until,
				       u.created_at, u.updated_at
				FROM user_groups ug
				INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
				WHERE ug.realm_id = :realmId AND ug.group_id = :groupId
				ORDER BY u.username ASC, u.id ASC
				LIMIT :limit OFFSET :offset
				""")
				.param("realmId", realmId)
				.param("groupId", groupId)
				.param("limit", limit)
				.param("offset", offset)
				.query(this::mapUserRow)
				.list();
	}

	public long countMembersByRealmAndGroup(UUID realmId, UUID groupId, String searchQuery) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT COUNT(*)
					FROM user_groups ug
					INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
					WHERE ug.realm_id = :realmId AND ug.group_id = :groupId
					  AND (LOWER(u.username) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(u.email, '')) LIKE :pattern ESCAPE '\\')
					""")
					.param("realmId", realmId)
					.param("groupId", groupId)
					.param("pattern", pattern)
					.query(Long.class)
					.single();
		}
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM user_groups ug
				INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
				WHERE ug.realm_id = :realmId AND ug.group_id = :groupId
				""")
				.param("realmId", realmId)
				.param("groupId", groupId)
				.query(Long.class)
				.single();
	}

	public List<User> findMemberCandidatesByRealmAndGroup(UUID realmId, UUID groupId, String searchQuery, int limit) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT u.id, u.realm_id, u.username, u.email, u.first_name, u.last_name,
					       u.enabled, u.email_verified, u.failed_login_attempts, u.locked_until,
					       u.created_at, u.updated_at
					FROM users u
					WHERE u.realm_id = :realmId
					  AND NOT EXISTS (
					      SELECT 1
					      FROM user_groups ug
					      WHERE ug.realm_id = u.realm_id
					        AND ug.group_id = :groupId
					        AND ug.user_id = u.id
					  )
					  AND (LOWER(u.username) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(u.email, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY u.username ASC, u.id ASC
					LIMIT :limit
					""")
					.param("realmId", realmId)
					.param("groupId", groupId)
					.param("pattern", pattern)
					.param("limit", limit)
					.query(this::mapUserRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT u.id, u.realm_id, u.username, u.email, u.first_name, u.last_name,
				       u.enabled, u.email_verified, u.failed_login_attempts, u.locked_until,
				       u.created_at, u.updated_at
				FROM users u
				WHERE u.realm_id = :realmId
				  AND NOT EXISTS (
				      SELECT 1
				      FROM user_groups ug
				      WHERE ug.realm_id = u.realm_id
				        AND ug.group_id = :groupId
				        AND ug.user_id = u.id
				  )
				ORDER BY u.username ASC, u.id ASC
				LIMIT :limit
				""")
				.param("realmId", realmId)
				.param("groupId", groupId)
				.param("limit", limit)
				.query(this::mapUserRow)
				.list();
	}

	public List<Group> findGroupsByRealmAndUser(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT g.id, g.realm_id, g.name, g.description, g.created_at, g.updated_at
				FROM groups g
				INNER JOIN user_groups ug ON ug.group_id = g.id AND ug.realm_id = g.realm_id
				INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
				WHERE g.realm_id = :realmId AND ug.user_id = :userId
				ORDER BY g.name ASC
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query(this::mapGroupRow)
				.list();
	}

	public List<Group> findGroupsPageByRealmAndUser(
			UUID realmId,
			UUID userId,
			String searchQuery,
			int limit,
			int offset
	) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT g.id, g.realm_id, g.name, g.description, g.created_at, g.updated_at
					FROM groups g
					INNER JOIN user_groups ug ON ug.group_id = g.id AND ug.realm_id = g.realm_id
					INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
					WHERE g.realm_id = :realmId AND ug.user_id = :userId
					  AND (LOWER(g.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(g.description, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY g.name ASC, g.id ASC
					LIMIT :limit OFFSET :offset
					""")
					.param("realmId", realmId)
					.param("userId", userId)
					.param("pattern", pattern)
					.param("limit", limit)
					.param("offset", offset)
					.query(this::mapGroupRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT g.id, g.realm_id, g.name, g.description, g.created_at, g.updated_at
				FROM groups g
				INNER JOIN user_groups ug ON ug.group_id = g.id AND ug.realm_id = g.realm_id
				INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
				WHERE g.realm_id = :realmId AND ug.user_id = :userId
				ORDER BY g.name ASC, g.id ASC
				LIMIT :limit OFFSET :offset
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("limit", limit)
				.param("offset", offset)
				.query(this::mapGroupRow)
				.list();
	}

	public long countGroupsByRealmAndUser(UUID realmId, UUID userId, String searchQuery) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT COUNT(*)
					FROM groups g
					INNER JOIN user_groups ug ON ug.group_id = g.id AND ug.realm_id = g.realm_id
					INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
					WHERE g.realm_id = :realmId AND ug.user_id = :userId
					  AND (LOWER(g.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(g.description, '')) LIKE :pattern ESCAPE '\\')
					""")
					.param("realmId", realmId)
					.param("userId", userId)
					.param("pattern", pattern)
					.query(Long.class)
					.single();
		}
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM groups g
				INNER JOIN user_groups ug ON ug.group_id = g.id AND ug.realm_id = g.realm_id
				INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
				WHERE g.realm_id = :realmId AND ug.user_id = :userId
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query(Long.class)
				.single();
	}

	public List<Group> findGroupCandidatesByRealmAndUser(UUID realmId, UUID userId, String searchQuery, int limit) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT g.id, g.realm_id, g.name, g.description, g.created_at, g.updated_at
					FROM groups g
					WHERE g.realm_id = :realmId
					  AND NOT EXISTS (
					      SELECT 1
					      FROM user_groups ug
					      WHERE ug.realm_id = g.realm_id
					        AND ug.user_id = :userId
					        AND ug.group_id = g.id
					  )
					  AND (LOWER(g.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(g.description, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY g.name ASC, g.id ASC
					LIMIT :limit
					""")
					.param("realmId", realmId)
					.param("userId", userId)
					.param("pattern", pattern)
					.param("limit", limit)
					.query(this::mapGroupRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT g.id, g.realm_id, g.name, g.description, g.created_at, g.updated_at
				FROM groups g
				WHERE g.realm_id = :realmId
				  AND NOT EXISTS (
				      SELECT 1
				      FROM user_groups ug
				      WHERE ug.realm_id = g.realm_id
				        AND ug.user_id = :userId
				        AND ug.group_id = g.id
				  )
				ORDER BY g.name ASC, g.id ASC
				LIMIT :limit
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("limit", limit)
				.query(this::mapGroupRow)
				.list();
	}

	public boolean addRole(UUID realmId, UUID groupId, UUID roleId) {
		return this.jdbcClient.sql("""
				INSERT INTO group_roles (realm_id, group_id, role_id)
				VALUES (:realmId, :groupId, :roleId)
				ON CONFLICT (group_id, role_id) DO NOTHING
				""")
				.param("realmId", realmId)
				.param("groupId", groupId)
				.param("roleId", roleId)
				.update() > 0;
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

	public List<Role> findRolesByRealmAndGroup(UUID realmId, UUID groupId) {
		return this.jdbcClient.sql("""
				SELECT r.id, r.realm_id, r.name, r.description, r.created_at
				FROM group_roles gr
				INNER JOIN roles r ON r.id = gr.role_id AND r.realm_id = gr.realm_id
				WHERE gr.realm_id = :realmId AND gr.group_id = :groupId
				ORDER BY r.name ASC
				""")
				.param("realmId", realmId)
				.param("groupId", groupId)
				.query(this::mapRoleRow)
				.list();
	}

	public List<Role> findRolesPageByRealmAndGroup(
			UUID realmId,
			UUID groupId,
			String searchQuery,
			int limit,
			int offset
	) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT r.id, r.realm_id, r.name, r.description, r.created_at
					FROM group_roles gr
					INNER JOIN roles r ON r.id = gr.role_id AND r.realm_id = gr.realm_id
					WHERE gr.realm_id = :realmId AND gr.group_id = :groupId
					  AND (LOWER(r.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(r.description, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY r.name ASC, r.id ASC
					LIMIT :limit OFFSET :offset
					""")
					.param("realmId", realmId)
					.param("groupId", groupId)
					.param("pattern", pattern)
					.param("limit", limit)
					.param("offset", offset)
					.query(this::mapRoleRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT r.id, r.realm_id, r.name, r.description, r.created_at
				FROM group_roles gr
				INNER JOIN roles r ON r.id = gr.role_id AND r.realm_id = gr.realm_id
				WHERE gr.realm_id = :realmId AND gr.group_id = :groupId
				ORDER BY r.name ASC, r.id ASC
				LIMIT :limit OFFSET :offset
				""")
				.param("realmId", realmId)
				.param("groupId", groupId)
				.param("limit", limit)
				.param("offset", offset)
				.query(this::mapRoleRow)
				.list();
	}

	public long countRolesByRealmAndGroup(UUID realmId, UUID groupId, String searchQuery) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT COUNT(*)
					FROM group_roles gr
					INNER JOIN roles r ON r.id = gr.role_id AND r.realm_id = gr.realm_id
					WHERE gr.realm_id = :realmId AND gr.group_id = :groupId
					  AND (LOWER(r.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(r.description, '')) LIKE :pattern ESCAPE '\\')
					""")
					.param("realmId", realmId)
					.param("groupId", groupId)
					.param("pattern", pattern)
					.query(Long.class)
					.single();
		}
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM group_roles gr
				INNER JOIN roles r ON r.id = gr.role_id AND r.realm_id = gr.realm_id
				WHERE gr.realm_id = :realmId AND gr.group_id = :groupId
				""")
				.param("realmId", realmId)
				.param("groupId", groupId)
				.query(Long.class)
				.single();
	}

	public List<Role> findRoleCandidatesByRealmAndGroup(UUID realmId, UUID groupId, String searchQuery, int limit) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT r.id, r.realm_id, r.name, r.description, r.created_at
					FROM roles r
					WHERE r.realm_id = :realmId
					  AND NOT EXISTS (
					      SELECT 1
					      FROM group_roles gr
					      WHERE gr.realm_id = r.realm_id
					        AND gr.group_id = :groupId
					        AND gr.role_id = r.id
					  )
					  AND (LOWER(r.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(r.description, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY r.name ASC, r.id ASC
					LIMIT :limit
					""")
					.param("realmId", realmId)
					.param("groupId", groupId)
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
				      FROM group_roles gr
				      WHERE gr.realm_id = r.realm_id
				        AND gr.group_id = :groupId
				        AND gr.role_id = r.id
				  )
				ORDER BY r.name ASC, r.id ASC
				LIMIT :limit
				""")
				.param("realmId", realmId)
				.param("groupId", groupId)
				.param("limit", limit)
				.query(this::mapRoleRow)
				.list();
	}

	public Map<UUID, List<String>> findRoleNamesByGroupForRealm(UUID realmId) {
		Map<UUID, List<String>> roleNamesByGroup = new LinkedHashMap<>();
		this.jdbcClient.sql("""
				SELECT gr.group_id, r.name AS role_name
				FROM group_roles gr
				INNER JOIN roles r ON r.id = gr.role_id AND r.realm_id = gr.realm_id
				WHERE gr.realm_id = :realmId
				ORDER BY gr.group_id ASC, r.name ASC
				""")
				.param("realmId", realmId)
				.query(rs -> {
					UUID groupId = rs.getObject("group_id", UUID.class);
					String roleName = rs.getString("role_name");
					roleNamesByGroup.computeIfAbsent(groupId, ignored -> new ArrayList<>()).add(roleName);
				});
		return roleNamesByGroup;
	}

	public List<InheritedRoleGroupRow> findInheritedRoleGroupRowsByRealmAndUser(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT r.id AS role_id,
				       r.realm_id AS role_realm_id,
				       r.name AS role_name,
				       r.description AS role_description,
				       r.created_at AS role_created_at,
				       g.name AS group_name
				FROM user_groups ug
				INNER JOIN groups g ON g.id = ug.group_id AND g.realm_id = ug.realm_id
				INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
				INNER JOIN group_roles gr ON gr.group_id = g.id AND gr.realm_id = g.realm_id
				INNER JOIN roles r ON r.id = gr.role_id AND r.realm_id = gr.realm_id
				WHERE ug.realm_id = :realmId AND ug.user_id = :userId
				ORDER BY r.name ASC, g.name ASC
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query((rs, rowNum) -> new InheritedRoleGroupRow(
						new Role(
								rs.getObject("role_id", UUID.class),
								rs.getObject("role_realm_id", UUID.class),
								rs.getString("role_name"),
								rs.getString("role_description"),
								rs.getTimestamp("role_created_at").toInstant()
						),
						rs.getString("group_name")
				))
				.list();
	}

	public List<String> findEffectiveRoleNamesByRealmAndUser(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT role_name
				FROM (
				    SELECT r.name AS role_name
				    FROM user_roles ur
				    INNER JOIN roles r ON r.id = ur.role_id AND r.realm_id = ur.realm_id
				    WHERE ur.realm_id = :realmId AND ur.user_id = :userId
				    UNION
				    SELECT r.name AS role_name
				    FROM user_groups ug
				    INNER JOIN groups g ON g.id = ug.group_id AND g.realm_id = ug.realm_id
				    INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
				    INNER JOIN group_roles gr ON gr.group_id = g.id AND gr.realm_id = g.realm_id
				    INNER JOIN roles r ON r.id = gr.role_id AND r.realm_id = gr.realm_id
				    WHERE ug.realm_id = :realmId AND ug.user_id = :userId
				) effective_roles
				ORDER BY role_name ASC
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query(String.class)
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

	private Role mapRoleRow(ResultSet rs, int rowNum) throws SQLException {
		return new Role(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getString("name"),
				rs.getString("description"),
				rs.getTimestamp("created_at").toInstant()
		);
	}

	private User mapUserRow(ResultSet rs, int rowNum) throws SQLException {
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

	public record InheritedRoleGroupRow(Role role, String groupName) {
	}

}
