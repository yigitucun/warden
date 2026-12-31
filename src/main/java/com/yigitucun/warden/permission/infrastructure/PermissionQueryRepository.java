package com.yigitucun.warden.permission.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.permission.application.PermissionSummary;
import com.yigitucun.warden.permission.domain.Permission;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class PermissionQueryRepository {

	private final JdbcClient jdbcClient;

	public PermissionQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public List<PermissionSummary> findSummariesPageByRealm(
			UUID realmId,
			String searchQuery,
			int limit,
			int offset
	) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					WITH paged_permissions AS (
					    SELECT p.id, p.realm_id, p.name, p.description, p.created_at, p.updated_at
					    FROM permissions p
					    WHERE p.realm_id = :realmId
					      AND (LOWER(p.name) LIKE :pattern ESCAPE '\\'
					           OR LOWER(COALESCE(p.description, '')) LIKE :pattern ESCAPE '\\')
					    ORDER BY p.name ASC, p.id ASC
					    LIMIT :limit OFFSET :offset
					),
					role_counts AS (
					    SELECT rp.permission_id, COUNT(*) AS role_count
					    FROM role_permissions rp
					    INNER JOIN roles r ON r.id = rp.role_id AND r.realm_id = rp.realm_id
					    WHERE rp.realm_id = :realmId
					      AND rp.permission_id IN (SELECT id FROM paged_permissions)
					    GROUP BY rp.permission_id
					)
					SELECT pp.id, pp.realm_id, pp.name, pp.description, pp.created_at, pp.updated_at,
					       COALESCE(rc.role_count, 0) AS role_count
					FROM paged_permissions pp
					LEFT JOIN role_counts rc ON rc.permission_id = pp.id
					ORDER BY pp.name ASC, pp.id ASC
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.param("limit", limit)
					.param("offset", offset)
					.query(this::mapSummaryRow)
					.list();
		}
		return this.jdbcClient.sql("""
				WITH paged_permissions AS (
				    SELECT p.id, p.realm_id, p.name, p.description, p.created_at, p.updated_at
				    FROM permissions p
				    WHERE p.realm_id = :realmId
				    ORDER BY p.name ASC, p.id ASC
				    LIMIT :limit OFFSET :offset
				),
				role_counts AS (
				    SELECT rp.permission_id, COUNT(*) AS role_count
				    FROM role_permissions rp
				    INNER JOIN roles r ON r.id = rp.role_id AND r.realm_id = rp.realm_id
				    WHERE rp.realm_id = :realmId
				      AND rp.permission_id IN (SELECT id FROM paged_permissions)
				    GROUP BY rp.permission_id
				)
				SELECT pp.id, pp.realm_id, pp.name, pp.description, pp.created_at, pp.updated_at,
				       COALESCE(rc.role_count, 0) AS role_count
				FROM paged_permissions pp
				LEFT JOIN role_counts rc ON rc.permission_id = pp.id
				ORDER BY pp.name ASC, pp.id ASC
				""")
				.param("realmId", realmId)
				.param("limit", limit)
				.param("offset", offset)
				.query(this::mapSummaryRow)
				.list();
	}

	public List<PermissionSummary> findSummariesByRealm(UUID realmId, String searchQuery) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					WITH filtered_permissions AS (
					    SELECT p.id, p.realm_id, p.name, p.description, p.created_at, p.updated_at
					    FROM permissions p
					    WHERE p.realm_id = :realmId
					      AND (LOWER(p.name) LIKE :pattern ESCAPE '\\'
					           OR LOWER(COALESCE(p.description, '')) LIKE :pattern ESCAPE '\\')
					),
					role_counts AS (
					    SELECT rp.permission_id, COUNT(*) AS role_count
					    FROM role_permissions rp
					    INNER JOIN roles r ON r.id = rp.role_id AND r.realm_id = rp.realm_id
					    WHERE rp.realm_id = :realmId
					      AND rp.permission_id IN (SELECT id FROM filtered_permissions)
					    GROUP BY rp.permission_id
					)
					SELECT fp.id, fp.realm_id, fp.name, fp.description, fp.created_at, fp.updated_at,
					       COALESCE(rc.role_count, 0) AS role_count
					FROM filtered_permissions fp
					LEFT JOIN role_counts rc ON rc.permission_id = fp.id
					ORDER BY fp.name ASC, fp.id ASC
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.query(this::mapSummaryRow)
					.list();
		}
		return this.jdbcClient.sql("""
				WITH role_counts AS (
				    SELECT rp.permission_id, COUNT(*) AS role_count
				    FROM role_permissions rp
				    INNER JOIN roles r ON r.id = rp.role_id AND r.realm_id = rp.realm_id
				    WHERE rp.realm_id = :realmId
				    GROUP BY rp.permission_id
				)
				SELECT p.id, p.realm_id, p.name, p.description, p.created_at, p.updated_at,
				       COALESCE(rc.role_count, 0) AS role_count
				FROM permissions p
				LEFT JOIN role_counts rc ON rc.permission_id = p.id
				WHERE p.realm_id = :realmId
				ORDER BY p.name ASC, p.id ASC
				""")
				.param("realmId", realmId)
				.query(this::mapSummaryRow)
				.list();
	}

	public long countByRealm(UUID realmId, String searchQuery) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT COUNT(*)
					FROM permissions p
					WHERE p.realm_id = :realmId
					  AND (LOWER(p.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(p.description, '')) LIKE :pattern ESCAPE '\\')
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.query(Long.class)
					.single();
		}
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM permissions p
				WHERE p.realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(Long.class)
				.single();
	}

	public long countRolesByRealmAndPermission(UUID realmId, UUID permissionId) {
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM role_permissions rp
				INNER JOIN roles r ON r.id = rp.role_id AND r.realm_id = rp.realm_id
				WHERE rp.realm_id = :realmId AND rp.permission_id = :permissionId
				""")
				.param("realmId", realmId)
				.param("permissionId", permissionId)
				.query(Long.class)
				.single();
	}

	public Map<UUID, Long> countRolesByRealmAndPermissions(UUID realmId, Collection<UUID> permissionIds) {
		if (permissionIds == null || permissionIds.isEmpty()) {
			return Map.of();
		}
		Map<UUID, Long> counts = new LinkedHashMap<>();
		this.jdbcClient.sql("""
				SELECT rp.permission_id, COUNT(*) AS role_count
				FROM role_permissions rp
				INNER JOIN roles r ON r.id = rp.role_id AND r.realm_id = rp.realm_id
				WHERE rp.realm_id = :realmId
				  AND rp.permission_id IN (:permissionIds)
				GROUP BY rp.permission_id
				""")
				.param("realmId", realmId)
				.param("permissionIds", permissionIds)
				.query(rs -> {
					counts.put(rs.getObject("permission_id", UUID.class), rs.getLong("role_count"));
				});
		return counts;
	}

	public boolean assignToRole(UUID realmId, UUID roleId, UUID permissionId, Instant createdAt) {
		return this.jdbcClient.sql("""
				INSERT INTO role_permissions (realm_id, role_id, permission_id, created_at)
				VALUES (:realmId, :roleId, :permissionId, :createdAt)
				ON CONFLICT (realm_id, role_id, permission_id) DO NOTHING
				""")
				.param("realmId", realmId)
				.param("roleId", roleId)
				.param("permissionId", permissionId)
				.param("createdAt", Timestamp.from(createdAt))
				.update() > 0;
	}

	public boolean revokeFromRole(UUID realmId, UUID roleId, UUID permissionId) {
		return this.jdbcClient.sql("""
				DELETE FROM role_permissions
				WHERE realm_id = :realmId AND role_id = :roleId AND permission_id = :permissionId
				""")
				.param("realmId", realmId)
				.param("roleId", roleId)
				.param("permissionId", permissionId)
				.update() > 0;
	}

	public List<Permission> findPermissionsByRealmAndRole(UUID realmId, UUID roleId) {
		return this.jdbcClient.sql("""
				SELECT p.id, p.realm_id, p.name, p.description, p.created_at, p.updated_at
				FROM role_permissions rp
				INNER JOIN permissions p ON p.id = rp.permission_id AND p.realm_id = rp.realm_id
				WHERE rp.realm_id = :realmId AND rp.role_id = :roleId
				ORDER BY p.name ASC, p.id ASC
				""")
				.param("realmId", realmId)
				.param("roleId", roleId)
				.query(this::mapPermissionRow)
				.list();
	}

	public List<Permission> findRolePermissionCandidates(
			UUID realmId,
			UUID roleId,
			String searchQuery,
			int limit
	) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT p.id, p.realm_id, p.name, p.description, p.created_at, p.updated_at
					FROM permissions p
					WHERE p.realm_id = :realmId
					  AND NOT EXISTS (
					      SELECT 1
					      FROM role_permissions rp
					      WHERE rp.realm_id = p.realm_id
					        AND rp.role_id = :roleId
					        AND rp.permission_id = p.id
					  )
					  AND (LOWER(p.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(p.description, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY p.name ASC, p.id ASC
					LIMIT :limit
					""")
					.param("realmId", realmId)
					.param("roleId", roleId)
					.param("pattern", pattern)
					.param("limit", limit)
					.query(this::mapPermissionRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT p.id, p.realm_id, p.name, p.description, p.created_at, p.updated_at
				FROM permissions p
				WHERE p.realm_id = :realmId
				  AND NOT EXISTS (
				      SELECT 1
				      FROM role_permissions rp
				      WHERE rp.realm_id = p.realm_id
				        AND rp.role_id = :roleId
				        AND rp.permission_id = p.id
				  )
				ORDER BY p.name ASC, p.id ASC
				LIMIT :limit
				""")
				.param("realmId", realmId)
				.param("roleId", roleId)
				.param("limit", limit)
				.query(this::mapPermissionRow)
				.list();
	}

	public Map<UUID, List<String>> findPermissionNamesByRoleForRealm(UUID realmId) {
		Map<UUID, List<String>> result = new LinkedHashMap<>();
		this.jdbcClient.sql("""
				SELECT rp.role_id, p.name AS permission_name
				FROM role_permissions rp
				INNER JOIN permissions p ON p.id = rp.permission_id AND p.realm_id = rp.realm_id
				WHERE rp.realm_id = :realmId
				ORDER BY rp.role_id ASC, p.name ASC
				""")
				.param("realmId", realmId)
				.query(rs -> {
					UUID roleId = rs.getObject("role_id", UUID.class);
					String permissionName = rs.getString("permission_name");
					result.computeIfAbsent(roleId, ignored -> new ArrayList<>()).add(permissionName);
				});
		return result;
	}

	public List<String> findEffectivePermissionNamesByRealmAndUser(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT permission_name
				FROM (
				    SELECT p.name AS permission_name
				    FROM user_roles ur
				    INNER JOIN roles r ON r.id = ur.role_id AND r.realm_id = ur.realm_id
				    INNER JOIN role_permissions rp ON rp.role_id = r.id AND rp.realm_id = r.realm_id
				    INNER JOIN permissions p ON p.id = rp.permission_id AND p.realm_id = rp.realm_id
				    WHERE ur.realm_id = :realmId AND ur.user_id = :userId
				    UNION
				    SELECT p.name AS permission_name
				    FROM user_groups ug
				    INNER JOIN groups g ON g.id = ug.group_id AND g.realm_id = ug.realm_id
				    INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
				    INNER JOIN group_roles gr ON gr.group_id = g.id AND gr.realm_id = g.realm_id
				    INNER JOIN roles r ON r.id = gr.role_id AND r.realm_id = gr.realm_id
				    INNER JOIN role_permissions rp ON rp.role_id = r.id AND rp.realm_id = r.realm_id
				    INNER JOIN permissions p ON p.id = rp.permission_id AND p.realm_id = rp.realm_id
				    WHERE ug.realm_id = :realmId AND ug.user_id = :userId
				) effective_permissions
				ORDER BY permission_name ASC
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query(String.class)
				.list();
	}

	private PermissionSummary mapSummaryRow(ResultSet rs, int rowNum) throws SQLException {
		return new PermissionSummary(mapPermissionRow(rs, rowNum), rs.getLong("role_count"));
	}

	private Permission mapPermissionRow(ResultSet rs, int rowNum) throws SQLException {
		return new Permission(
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

}
