package com.yigitucun.warden.scim.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.scim.application.ScimGroupModels.ScimGroupMemberView;
import com.yigitucun.warden.scim.domain.ScimFilter;
import com.yigitucun.warden.scim.domain.ScimFilterAttribute;
import com.yigitucun.warden.scim.domain.ScimFilterOperator;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/**
 * Realm- and organization-scoped JDBC query repository for SCIM 2.0 {@code /Groups}.
 * Compiles {@link ScimFilter} AST nodes into strictly parameterized PostgreSQL SQL predicates
 * and batch-fetches group members without N+1 queries.
 */
@Repository
public class ScimGroupQueryRepository {

	public static final int DEFAULT_MAX_MEMBERS_PER_GROUP = 1_000;
	public static final int DEFAULT_MAX_TOTAL_MEMBER_ROWS = 10_000;

	private static final Logger log = LoggerFactory.getLogger(ScimGroupQueryRepository.class);

	private final JdbcClient jdbcClient;

	public ScimGroupQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public long countGroups(UUID realmId, @Nullable UUID organizationId, @Nullable ScimFilter filter) {
		StringBuilder sql = new StringBuilder();
		Map<String, Object> params = new LinkedHashMap<>();
		sql.append("SELECT COUNT(*) FROM groups g ");
		appendScopeAndFilter(sql, params, realmId, organizationId, filter);

		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString());
		for (Map.Entry<String, Object> entry : params.entrySet()) {
			spec = spec.param(entry.getKey(), entry.getValue());
		}
		return spec.query(Long.class).single();
	}

	public List<Group> findGroups(
			UUID realmId,
			@Nullable UUID organizationId,
			@Nullable ScimFilter filter,
			int limit,
			int offset
	) {
		StringBuilder sql = new StringBuilder();
		Map<String, Object> params = new LinkedHashMap<>();
		sql.append("""
				SELECT g.id, g.realm_id, g.name, g.description, g.scim_external_id, g.created_at, g.updated_at
				FROM groups g
				""");
		appendScopeAndFilter(sql, params, realmId, organizationId, filter);
		sql.append(" ORDER BY g.created_at ASC, g.id ASC LIMIT :limit OFFSET :offset");
		params.put("limit", limit);
		params.put("offset", offset);

		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString());
		for (Map.Entry<String, Object> entry : params.entrySet()) {
			spec = spec.param(entry.getKey(), entry.getValue());
		}
		return spec.query(this::mapGroupRow).list();
	}

	/**
	 * Batch-fetches group members for all {@code groupIds} in a single bounded parameterized query
	 * (zero N+1, safe per-group and total-row memory bounds).
	 * When {@code organizationId} is non-null, only members belonging to that organization are exposed.
	 */
	public Map<UUID, List<ScimGroupMemberView>> findMembersForGroups(
			UUID realmId,
			@Nullable UUID organizationId,
			Collection<UUID> groupIds
	) {
		return findMembersForGroups(
				realmId,
				organizationId,
				groupIds,
				DEFAULT_MAX_MEMBERS_PER_GROUP,
				DEFAULT_MAX_TOTAL_MEMBER_ROWS
		);
	}

	public Map<UUID, List<ScimGroupMemberView>> findMembersForGroups(
			UUID realmId,
			@Nullable UUID organizationId,
			Collection<UUID> groupIds,
			int maxMembersPerGroup,
			int maxTotalRows
	) {
		if (groupIds == null || groupIds.isEmpty()) {
			return Map.of();
		}
		int perGroupCap = Math.max(1, maxMembersPerGroup);
		int totalCap = Math.max(1, maxTotalRows);
		UUID[] sortedGroupIds = groupIds.stream()
				.distinct()
				.sorted()
				.toArray(UUID[]::new);

		Map<UUID, List<ScimGroupMemberView>> result = new LinkedHashMap<>();
		int[] totalRows = { 0 };
		boolean[] truncated = { false };

		if (organizationId != null) {
			this.jdbcClient.sql("""
					SELECT g.group_id, m.user_id, m.username, m.first_name, m.last_name
					FROM UNNEST(:groupIds) AS g(group_id)
					CROSS JOIN LATERAL (
					    SELECT u.id AS user_id, u.username, u.first_name, u.last_name
					    FROM user_groups ug
					    INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
					    INNER JOIN organization_members om
					            ON om.realm_id = u.realm_id
					           AND om.user_id = u.id
					           AND om.organization_id = :organizationId
					    WHERE ug.realm_id = :realmId
					      AND ug.group_id = g.group_id
					    ORDER BY u.username ASC, u.id ASC
					    LIMIT :perGroupLimit
					) m
					LIMIT :totalLimit
					""")
					.param("realmId", realmId)
					.param("organizationId", organizationId)
					.param("groupIds", sortedGroupIds)
					.param("perGroupLimit", perGroupCap + 1)
					.param("totalLimit", totalCap + 1)
					.query(rs -> {
						collectBoundedMemberRow(rs, result, perGroupCap, totalCap, totalRows, truncated);
					});
		}
		else {
			this.jdbcClient.sql("""
					SELECT g.group_id, m.user_id, m.username, m.first_name, m.last_name
					FROM UNNEST(:groupIds) AS g(group_id)
					CROSS JOIN LATERAL (
					    SELECT u.id AS user_id, u.username, u.first_name, u.last_name
					    FROM user_groups ug
					    INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
					    WHERE ug.realm_id = :realmId
					      AND ug.group_id = g.group_id
					    ORDER BY u.username ASC, u.id ASC
					    LIMIT :perGroupLimit
					) m
					LIMIT :totalLimit
					""")
					.param("realmId", realmId)
					.param("groupIds", sortedGroupIds)
					.param("perGroupLimit", perGroupCap + 1)
					.param("totalLimit", totalCap + 1)
					.query(rs -> {
						collectBoundedMemberRow(rs, result, perGroupCap, totalCap, totalRows, truncated);
					});
		}

		if (truncated[0]) {
			log.warn(
					"SCIM /Groups member batch fetch reached safety bound (realmId={}, groups={}, perGroupCap={}, totalCap={}); "
							+ "clients listing large groups should pass excludedAttributes=members",
					realmId,
					sortedGroupIds.length,
					perGroupCap,
					totalCap
			);
		}
		return result;
	}

	private static void collectBoundedMemberRow(
			ResultSet rs,
			Map<UUID, List<ScimGroupMemberView>> result,
			int perGroupCap,
			int totalCap,
			int[] totalRows,
			boolean[] truncated
	) throws SQLException {
		if (totalRows[0] >= totalCap) {
			truncated[0] = true;
			return;
		}
		UUID groupId = rs.getObject("group_id", UUID.class);
		List<ScimGroupMemberView> groupMembers = result.computeIfAbsent(groupId, ignored -> new ArrayList<>());
		if (groupMembers.size() >= perGroupCap) {
			truncated[0] = true;
			return;
		}
		groupMembers.add(new ScimGroupMemberView(
				rs.getObject("user_id", UUID.class),
				rs.getString("username"),
				rs.getString("first_name"),
				rs.getString("last_name")
		));
		totalRows[0]++;
	}

	/**
	 * Returns current member IDs of {@code groupId} visible within the caller's realm/org scope.
	 */
	public Set<UUID> findMemberIdsInScope(UUID realmId, @Nullable UUID organizationId, UUID groupId) {
		List<UUID> ids;
		if (organizationId != null) {
			ids = this.jdbcClient.sql("""
					SELECT ug.user_id
					FROM user_groups ug
					INNER JOIN organization_members om
					        ON om.realm_id = ug.realm_id
					       AND om.user_id = ug.user_id
					       AND om.organization_id = :organizationId
					WHERE ug.realm_id = :realmId
					  AND ug.group_id = :groupId
					ORDER BY ug.user_id ASC
					""")
					.param("realmId", realmId)
					.param("organizationId", organizationId)
					.param("groupId", groupId)
					.query(UUID.class)
					.list();
		}
		else {
			ids = this.jdbcClient.sql("""
					SELECT ug.user_id
					FROM user_groups ug
					WHERE ug.realm_id = :realmId
					  AND ug.group_id = :groupId
					ORDER BY ug.user_id ASC
					""")
					.param("realmId", realmId)
					.param("groupId", groupId)
					.query(UUID.class)
					.list();
		}
		return new LinkedHashSet<>(ids);
	}

	/**
	 * Batch-validates which candidate user IDs exist within {@code realmId} (and within
	 * {@code organizationId} when org-scoped), returning a map of {@code userId -> username}.
	 */
	public Map<UUID, String> findExistingUsernamesInScope(
			UUID realmId,
			@Nullable UUID organizationId,
			Collection<UUID> userIds
	) {
		if (userIds == null || userIds.isEmpty()) {
			return Map.of();
		}
		Map<UUID, String> found = new LinkedHashMap<>();
		if (organizationId != null) {
			this.jdbcClient.sql("""
					SELECT u.id, u.username
					FROM users u
					INNER JOIN organization_members om
					        ON om.realm_id = u.realm_id
					       AND om.user_id = u.id
					       AND om.organization_id = :organizationId
					WHERE u.realm_id = :realmId
					  AND u.id IN (:userIds)
					""")
					.param("realmId", realmId)
					.param("organizationId", organizationId)
					.param("userIds", userIds)
					.query(rs -> {
						found.put(rs.getObject("id", UUID.class), rs.getString("username"));
					});
		}
		else {
			this.jdbcClient.sql("""
					SELECT u.id, u.username
					FROM users u
					WHERE u.realm_id = :realmId
					  AND u.id IN (:userIds)
					""")
					.param("realmId", realmId)
					.param("userIds", userIds)
					.query(rs -> {
						found.put(rs.getObject("id", UUID.class), rs.getString("username"));
					});
		}
		return found;
	}

	public boolean isGroupLinkedToOrganization(UUID realmId, UUID organizationId, UUID groupId) {
		return this.jdbcClient.sql("""
				SELECT 1
				FROM organization_groups og
				WHERE og.realm_id = :realmId
				  AND og.organization_id = :organizationId
				  AND og.group_id = :groupId
				LIMIT 1
				""")
				.param("realmId", realmId)
				.param("organizationId", organizationId)
				.param("groupId", groupId)
				.query(Integer.class)
				.optional()
				.isPresent();
	}

	public boolean isGroupLinkedToOtherOrganizations(UUID realmId, UUID excludeOrganizationId, UUID groupId) {
		return this.jdbcClient.sql("""
				SELECT 1
				FROM organization_groups og
				WHERE og.realm_id = :realmId
				  AND og.group_id = :groupId
				  AND og.organization_id <> :excludeOrgId
				LIMIT 1
				""")
				.param("realmId", realmId)
				.param("groupId", groupId)
				.param("excludeOrgId", excludeOrganizationId)
				.query(Integer.class)
				.optional()
				.isPresent();
	}

	public boolean hasMembersOutsideOrganization(UUID realmId, UUID organizationId, UUID groupId) {
		return this.jdbcClient.sql("""
				SELECT 1
				FROM user_groups ug
				WHERE ug.realm_id = :realmId
				  AND ug.group_id = :groupId
				  AND NOT EXISTS (
				      SELECT 1
				      FROM organization_members om
				      WHERE om.realm_id = ug.realm_id
				        AND om.organization_id = :organizationId
				        AND om.user_id = ug.user_id
				  )
				LIMIT 1
				""")
				.param("realmId", realmId)
				.param("organizationId", organizationId)
				.param("groupId", groupId)
				.query(Integer.class)
				.optional()
				.isPresent();
	}

	private static void appendScopeAndFilter(
			StringBuilder sql,
			Map<String, Object> params,
			UUID realmId,
			@Nullable UUID organizationId,
			@Nullable ScimFilter filter
	) {
		if (organizationId != null) {
			sql.append("INNER JOIN organization_groups og ")
					.append("ON og.realm_id = g.realm_id AND og.group_id = g.id ")
					.append("AND og.organization_id = :organizationId ");
			params.put("organizationId", organizationId);
		}
		sql.append("WHERE g.realm_id = :realmId");
		params.put("realmId", realmId);

		if (filter != null) {
			sql.append(" AND (");
			compileFilter(filter, organizationId != null, sql, params, new int[] { 0 });
			sql.append(')');
		}
	}

	static void compileFilter(
			ScimFilter filter,
			boolean organizationScoped,
			StringBuilder sql,
			Map<String, Object> params,
			int[] paramCounter
	) {
		switch (filter) {
			case ScimFilter.Constant constant -> sql.append(constant.matches() ? "TRUE" : "FALSE");
			case ScimFilter.Not not -> {
				sql.append("NOT (");
				compileFilter(not.inner(), organizationScoped, sql, params, paramCounter);
				sql.append(')');
			}
			case ScimFilter.Logical logical -> {
				sql.append('(');
				compileFilter(logical.left(), organizationScoped, sql, params, paramCounter);
				sql.append(logical.operator() == ScimFilter.LogicalOperator.AND ? " AND " : " OR ");
				compileFilter(logical.right(), organizationScoped, sql, params, paramCounter);
				sql.append(')');
			}
			case ScimFilter.Presence presence -> compilePresence(presence.attribute(), organizationScoped, sql);
			case ScimFilter.Comparison comparison ->
					compileComparison(comparison, organizationScoped, sql, params, paramCounter);
		}
	}

	private static void compilePresence(
			ScimFilterAttribute attribute,
			boolean organizationScoped,
			StringBuilder sql
	) {
		switch (attribute) {
			case DISPLAY_NAME -> sql.append("(g.name IS NOT NULL AND g.name <> '')");
			case EXTERNAL_ID -> sql.append("(g.scim_external_id IS NOT NULL AND g.scim_external_id <> '')");
			case ID -> sql.append("(g.id IS NOT NULL)");
			case MEMBER_VALUE -> {
				if (organizationScoped) {
					sql.append("EXISTS (SELECT 1 FROM user_groups ug ")
							.append("INNER JOIN organization_members om ")
							.append("ON om.realm_id = ug.realm_id AND om.user_id = ug.user_id ")
							.append("AND om.organization_id = :organizationId ")
							.append("WHERE ug.realm_id = g.realm_id AND ug.group_id = g.id)");
				}
				else {
					sql.append("EXISTS (SELECT 1 FROM user_groups ug ")
							.append("WHERE ug.realm_id = g.realm_id AND ug.group_id = g.id)");
				}
			}
			default -> throw new IllegalStateException("Unexpected SCIM Group filter attribute: " + attribute);
		}
	}

	private static void compileComparison(
			ScimFilter.Comparison comparison,
			boolean organizationScoped,
			StringBuilder sql,
			Map<String, Object> params,
			int[] paramCounter
	) {
		ScimFilterAttribute attr = comparison.attribute();
		ScimFilterOperator op = comparison.operator();
		String value = comparison.stringValue() != null ? comparison.stringValue() : "";

		if (attr == ScimFilterAttribute.ID) {
			if (op == ScimFilterOperator.EQ) {
				UUID parsedId = tryParseUuid(value);
				if (parsedId == null) {
					sql.append("FALSE");
					return;
				}
				String param = nextParam(paramCounter);
				params.put(param, parsedId);
				sql.append("(g.id = :").append(param).append(')');
				return;
			}
			String param = nextParam(paramCounter);
			params.put(param, toLikePattern(op, value));
			sql.append("(LOWER(CAST(g.id AS TEXT)) LIKE :").append(param).append(" ESCAPE '\\')");
			return;
		}

		if (attr == ScimFilterAttribute.MEMBER_VALUE) {
			String orgJoin = organizationScoped
					? "INNER JOIN organization_members om "
							+ "ON om.realm_id = ug.realm_id AND om.user_id = ug.user_id "
							+ "AND om.organization_id = :organizationId "
					: "";
			if (op == ScimFilterOperator.EQ) {
				UUID parsedUserId = tryParseUuid(value);
				if (parsedUserId == null) {
					sql.append("FALSE");
					return;
				}
				String param = nextParam(paramCounter);
				params.put(param, parsedUserId);
				sql.append("EXISTS (SELECT 1 FROM user_groups ug ")
						.append(orgJoin)
						.append("WHERE ug.realm_id = g.realm_id AND ug.group_id = g.id AND ug.user_id = :")
						.append(param).append(')');
				return;
			}
			String param = nextParam(paramCounter);
			params.put(param, toLikePattern(op, value));
			sql.append("EXISTS (SELECT 1 FROM user_groups ug ")
					.append(orgJoin)
					.append("WHERE ug.realm_id = g.realm_id AND ug.group_id = g.id ")
					.append("AND LOWER(CAST(ug.user_id AS TEXT)) LIKE :").append(param).append(" ESCAPE '\\')");
			return;
		}

		String columnExpr = switch (attr) {
			case DISPLAY_NAME -> "g.name";
			case EXTERNAL_ID -> "g.scim_external_id";
			default -> throw new IllegalStateException("Unexpected SCIM Group filter attribute: " + attr);
		};

		String param = nextParam(paramCounter);
		if (op == ScimFilterOperator.EQ) {
			params.put(param, value.toLowerCase(Locale.ROOT));
			sql.append('(').append(columnExpr).append(" IS NOT NULL AND LOWER(")
					.append(columnExpr).append(") = :").append(param).append(')');
		}
		else {
			params.put(param, toLikePattern(op, value));
			sql.append('(').append(columnExpr).append(" IS NOT NULL AND LOWER(")
					.append(columnExpr).append(") LIKE :").append(param).append(" ESCAPE '\\')");
		}
	}

	private static String nextParam(int[] paramCounter) {
		return "p" + (paramCounter[0]++);
	}

	private static String toLikePattern(ScimFilterOperator op, String rawValue) {
		String escaped = rawValue.toLowerCase(Locale.ROOT)
				.replace("\\", "\\\\")
				.replace("%", "\\%")
				.replace("_", "\\_");
		return switch (op) {
			case CO -> "%" + escaped + "%";
			case SW -> escaped + "%";
			default -> escaped;
		};
	}

	private static @Nullable UUID tryParseUuid(String raw) {
		if (raw == null || raw.length() != 36) {
			return null;
		}
		try {
			return UUID.fromString(raw);
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
	}

	private Group mapGroupRow(ResultSet rs, int rowNum) throws SQLException {
		return new Group(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getString("name"),
				rs.getString("description"),
				rs.getString("scim_external_id"),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("updated_at").toInstant()
		);
	}

}
