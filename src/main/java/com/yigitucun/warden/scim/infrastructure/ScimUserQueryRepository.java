package com.yigitucun.warden.scim.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.scim.application.ScimUserModels.ScimUserGroupView;
import com.yigitucun.warden.scim.domain.ScimFilter;
import com.yigitucun.warden.scim.domain.ScimFilterAttribute;
import com.yigitucun.warden.scim.domain.ScimFilterOperator;
import com.yigitucun.warden.user.domain.User;
import org.jspecify.annotations.Nullable;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/**
 * Realm- and organization-scoped JDBC query repository for SCIM 2.0 {@code /Users}.
 * Compiles {@link ScimFilter} AST nodes into strictly parameterized PostgreSQL SQL predicates.
 */
@Repository
public class ScimUserQueryRepository {

	private static final String DISPLAY_NAME_EXPR =
			"COALESCE(NULLIF(BTRIM(CONCAT_WS(' ', NULLIF(BTRIM(u.first_name), ''), NULLIF(BTRIM(u.last_name), ''))), ''), u.username)";

	private final JdbcClient jdbcClient;

	public ScimUserQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public long countUsers(UUID realmId, @Nullable UUID organizationId, @Nullable ScimFilter filter) {
		StringBuilder sql = new StringBuilder();
		Map<String, Object> params = new LinkedHashMap<>();
		sql.append("SELECT COUNT(*) FROM users u ");
		appendScopeAndFilter(sql, params, realmId, organizationId, filter);

		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString());
		for (Map.Entry<String, Object> entry : params.entrySet()) {
			spec = spec.param(entry.getKey(), entry.getValue());
		}
		return spec.query(Long.class).single();
	}

	public List<User> findUsers(
			UUID realmId,
			@Nullable UUID organizationId,
			@Nullable ScimFilter filter,
			int limit,
			int offset
	) {
		StringBuilder sql = new StringBuilder();
		Map<String, Object> params = new LinkedHashMap<>();
		sql.append("""
				SELECT u.id, u.realm_id, u.username, u.email, u.first_name, u.last_name,
				       u.enabled, u.email_verified, u.email_mfa_enabled,
				       u.failed_login_attempts, u.locked_until, u.last_failed_login_at,
				       u.public_metadata::text AS public_metadata,
				       u.private_metadata::text AS private_metadata,
				       u.scim_external_id,
				       u.created_at, u.updated_at
				FROM users u
				""");
		appendScopeAndFilter(sql, params, realmId, organizationId, filter);
		sql.append(" ORDER BY u.created_at ASC, u.id ASC LIMIT :limit OFFSET :offset");
		params.put("limit", limit);
		params.put("offset", offset);

		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString());
		for (Map.Entry<String, Object> entry : params.entrySet()) {
			spec = spec.param(entry.getKey(), entry.getValue());
		}
		return spec.query(this::mapUserRow).list();
	}

	/**
	 * Batch-fetches direct group memberships for all {@code userIds} in a single parameterized query
	 * (zero N+1). When {@code organizationId} is non-null, only groups linked to that organization
	 * are included.
	 */
	public Map<UUID, List<ScimUserGroupView>> findGroupsForUsers(
			UUID realmId,
			@Nullable UUID organizationId,
			Collection<UUID> userIds
	) {
		if (userIds == null || userIds.isEmpty()) {
			return Map.of();
		}
		Map<UUID, List<ScimUserGroupView>> result = new LinkedHashMap<>();
		if (organizationId != null) {
			this.jdbcClient.sql("""
					SELECT ug.user_id, g.id AS group_id, g.name AS group_name
					FROM user_groups ug
					INNER JOIN groups g ON g.id = ug.group_id AND g.realm_id = ug.realm_id
					INNER JOIN organization_groups og
					        ON og.realm_id = g.realm_id
					       AND og.group_id = g.id
					       AND og.organization_id = :organizationId
					WHERE ug.realm_id = :realmId
					  AND ug.user_id IN (:userIds)
					ORDER BY ug.user_id ASC, g.name ASC, g.id ASC
					""")
					.param("realmId", realmId)
					.param("organizationId", organizationId)
					.param("userIds", userIds)
					.query(rs -> {
						UUID userId = rs.getObject("user_id", UUID.class);
						ScimUserGroupView group = new ScimUserGroupView(
								rs.getObject("group_id", UUID.class),
								rs.getString("group_name")
						);
						result.computeIfAbsent(userId, ignored -> new ArrayList<>()).add(group);
					});
		}
		else {
			this.jdbcClient.sql("""
					SELECT ug.user_id, g.id AS group_id, g.name AS group_name
					FROM user_groups ug
					INNER JOIN groups g ON g.id = ug.group_id AND g.realm_id = ug.realm_id
					WHERE ug.realm_id = :realmId
					  AND ug.user_id IN (:userIds)
					ORDER BY ug.user_id ASC, g.name ASC, g.id ASC
					""")
					.param("realmId", realmId)
					.param("userIds", userIds)
					.query(rs -> {
						UUID userId = rs.getObject("user_id", UUID.class);
						ScimUserGroupView group = new ScimUserGroupView(
								rs.getObject("group_id", UUID.class),
								rs.getString("group_name")
						);
						result.computeIfAbsent(userId, ignored -> new ArrayList<>()).add(group);
					});
		}
		return result;
	}

	public boolean isUserInOrganization(UUID realmId, UUID organizationId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT 1
				FROM organization_members om
				WHERE om.realm_id = :realmId
				  AND om.organization_id = :organizationId
				  AND om.user_id = :userId
				LIMIT 1
				""")
				.param("realmId", realmId)
				.param("organizationId", organizationId)
				.param("userId", userId)
				.query(Integer.class)
				.optional()
				.isPresent();
	}

	/**
	 * Checks whether the user belongs to any organization other than {@code excludeOrganizationId}
	 * within the realm (either via direct membership or via a linked organization group).
	 */
	public boolean belongsToOtherOrganizations(UUID realmId, UUID excludeOrganizationId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT 1
				WHERE EXISTS (
				    SELECT 1
				    FROM organization_members om
				    WHERE om.realm_id = :realmId
				      AND om.user_id = :userId
				      AND om.organization_id <> :excludeOrgId
				)
				OR EXISTS (
				    SELECT 1
				    FROM organization_groups og
				    INNER JOIN user_groups ug
				            ON ug.realm_id = og.realm_id
				           AND ug.group_id = og.group_id
				    WHERE og.realm_id = :realmId
				      AND ug.user_id = :userId
				      AND og.organization_id <> :excludeOrgId
				)
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("excludeOrgId", excludeOrganizationId)
				.query(Integer.class)
				.optional()
				.isPresent();
	}

	/**
	 * Checks whether the user is shared outside {@code excludeOrganizationId} within the realm,
	 * either through membership in another organization, direct realm-level role assignments,
	 * or delegated realm admin grants.
	 */
	public boolean isSharedOutsideOrganization(UUID realmId, UUID excludeOrganizationId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT 1
				WHERE EXISTS (
				    SELECT 1
				    FROM organization_members om
				    WHERE om.realm_id = :realmId
				      AND om.user_id = :userId
				      AND om.organization_id <> :excludeOrgId
				)
				OR EXISTS (
				    SELECT 1
				    FROM organization_groups og
				    INNER JOIN user_groups ug
				            ON ug.realm_id = og.realm_id
				           AND ug.group_id = og.group_id
				    WHERE og.realm_id = :realmId
				      AND ug.user_id = :userId
				      AND og.organization_id <> :excludeOrgId
				)
				OR EXISTS (
				    SELECT 1
				    FROM user_roles ur
				    WHERE ur.realm_id = :realmId
				      AND ur.user_id = :userId
				)
				OR EXISTS (
				    SELECT 1
				    FROM delegated_realm_admins dra
				    WHERE dra.user_id = :userId
				)
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("excludeOrgId", excludeOrganizationId)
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
			sql.append("INNER JOIN organization_members om ")
					.append("ON om.realm_id = u.realm_id AND om.user_id = u.id ")
					.append("AND om.organization_id = :organizationId ");
			params.put("organizationId", organizationId);
		}
		sql.append("WHERE u.realm_id = :realmId");
		params.put("realmId", realmId);

		if (filter != null) {
			sql.append(" AND (");
			compileFilter(filter, sql, params, new int[] { 0 });
			sql.append(')');
		}
	}

	static void compileFilter(
			ScimFilter filter,
			StringBuilder sql,
			Map<String, Object> params,
			int[] paramCounter
	) {
		switch (filter) {
			case ScimFilter.Constant constant -> sql.append(constant.matches() ? "TRUE" : "FALSE");
			case ScimFilter.Not not -> {
				sql.append("NOT (");
				compileFilter(not.inner(), sql, params, paramCounter);
				sql.append(')');
			}
			case ScimFilter.Logical logical -> {
				sql.append('(');
				compileFilter(logical.left(), sql, params, paramCounter);
				sql.append(logical.operator() == ScimFilter.LogicalOperator.AND ? " AND " : " OR ");
				compileFilter(logical.right(), sql, params, paramCounter);
				sql.append(')');
			}
			case ScimFilter.Presence presence -> compilePresence(presence.attribute(), sql);
			case ScimFilter.Comparison comparison -> compileComparison(comparison, sql, params, paramCounter);
		}
	}

	private static void compilePresence(ScimFilterAttribute attribute, StringBuilder sql) {
		switch (attribute) {
			case USER_NAME -> sql.append("(u.username IS NOT NULL AND u.username <> '')");
			case EXTERNAL_ID -> sql.append("(u.scim_external_id IS NOT NULL AND u.scim_external_id <> '')");
			case EMAIL_VALUE -> sql.append("(u.email IS NOT NULL AND u.email <> '')");
			case GIVEN_NAME -> sql.append("(u.first_name IS NOT NULL AND u.first_name <> '')");
			case FAMILY_NAME -> sql.append("(u.last_name IS NOT NULL AND u.last_name <> '')");
			case DISPLAY_NAME -> sql.append("(" + DISPLAY_NAME_EXPR + " IS NOT NULL AND " + DISPLAY_NAME_EXPR + " <> '')");
			case ID -> sql.append("(u.id IS NOT NULL)");
			case ACTIVE -> sql.append("TRUE");
			case MEMBER_VALUE -> throw new IllegalStateException("Unexpected SCIM User filter attribute: " + attribute);
		}
	}

	private static void compileComparison(
			ScimFilter.Comparison comparison,
			StringBuilder sql,
			Map<String, Object> params,
			int[] paramCounter
	) {
		ScimFilterAttribute attr = comparison.attribute();
		ScimFilterOperator op = comparison.operator();

		if (attr == ScimFilterAttribute.ACTIVE) {
			String param = nextParam(paramCounter);
			params.put(param, Boolean.TRUE.equals(comparison.booleanValue()));
			sql.append("(u.enabled = :").append(param).append(')');
			return;
		}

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
				sql.append("(u.id = :").append(param).append(')');
				return;
			}
			String param = nextParam(paramCounter);
			params.put(param, toLikePattern(op, value));
			sql.append("(LOWER(CAST(u.id AS TEXT)) LIKE :").append(param).append(" ESCAPE '\\')");
			return;
		}

		String columnExpr = switch (attr) {
			case USER_NAME -> "u.username";
			case EXTERNAL_ID -> "u.scim_external_id";
			case EMAIL_VALUE -> "u.email";
			case GIVEN_NAME -> "u.first_name";
			case FAMILY_NAME -> "u.last_name";
			case DISPLAY_NAME -> DISPLAY_NAME_EXPR;
			default -> throw new IllegalStateException("Unexpected SCIM filter attribute: " + attr);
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

	private User mapUserRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp lockedUntil = rs.getTimestamp("locked_until");
		Timestamp lastFailedLoginAt = rs.getTimestamp("last_failed_login_at");
		return new User(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getString("username"),
				rs.getString("email"),
				rs.getString("first_name"),
				rs.getString("last_name"),
				rs.getBoolean("enabled"),
				rs.getBoolean("email_verified"),
				rs.getBoolean("email_mfa_enabled"),
				rs.getInt("failed_login_attempts"),
				lockedUntil != null ? lockedUntil.toInstant() : null,
				lastFailedLoginAt != null ? lastFailedLoginAt.toInstant() : null,
				rs.getString("public_metadata"),
				rs.getString("private_metadata"),
				rs.getString("scim_external_id"),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("updated_at").toInstant()
		);
	}

}
