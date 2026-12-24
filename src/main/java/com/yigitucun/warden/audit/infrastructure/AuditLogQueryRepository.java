package com.yigitucun.warden.audit.infrastructure;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.audit.application.DailyActivityPoint;
import com.yigitucun.warden.audit.domain.AuditLog;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class AuditLogQueryRepository {

	private final JdbcClient jdbcClient;

	public AuditLogQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public List<AuditLog> findByRealm(UUID realmId, String actionFilter, int limit, int offset) {
		return findByRealm(realmId, actionFilter, null, null, null, limit, offset);
	}

	public List<AuditLog> findByRealm(
			UUID realmId,
			String actionFilter,
			String actorFilter,
			Instant from,
			Instant to,
			int limit,
			int offset
	) {
		StringBuilder sql = new StringBuilder("""
				SELECT id, realm_id, actor_user_id, actor_username, action, target_type, target_id,
				       ip_address, user_agent, details, created_at
				FROM audit_logs
				WHERE realm_id = :realmId
				""");
		appendRealmFilters(sql, actionFilter, actorFilter, from, to);
		sql.append(" ORDER BY created_at DESC, id DESC LIMIT :limit OFFSET :offset");

		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString())
				.param("realmId", realmId)
				.param("limit", limit)
				.param("offset", offset);
		spec = bindRealmFilterParams(spec, actionFilter, actorFilter, from, to);
		return spec.query(this::mapRow).list();
	}

	public long countByRealm(UUID realmId, String actionFilter) {
		return countByRealm(realmId, actionFilter, null, null, null);
	}

	public long countByRealm(
			UUID realmId,
			String actionFilter,
			String actorFilter,
			Instant from,
			Instant to
	) {
		StringBuilder sql = new StringBuilder("""
				SELECT COUNT(*)
				FROM audit_logs
				WHERE realm_id = :realmId
				""");
		appendRealmFilters(sql, actionFilter, actorFilter, from, to);

		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString())
				.param("realmId", realmId);
		spec = bindRealmFilterParams(spec, actionFilter, actorFilter, from, to);
		return spec.query(Long.class).single();
	}

	private static void appendRealmFilters(
			StringBuilder sql,
			String actionFilter,
			String actorFilter,
			Instant from,
			Instant to
	) {
		if (actionFilter != null && !actionFilter.isBlank()) {
			sql.append(" AND action = :action");
		}
		if (actorFilter != null && !actorFilter.isBlank()) {
			sql.append(" AND actor_username = :actor");
		}
		if (from != null) {
			sql.append(" AND created_at >= :from");
		}
		if (to != null) {
			sql.append(" AND created_at <= :to");
		}
	}

	private static JdbcClient.StatementSpec bindRealmFilterParams(
			JdbcClient.StatementSpec spec,
			String actionFilter,
			String actorFilter,
			Instant from,
			Instant to
	) {
		JdbcClient.StatementSpec bound = spec;
		if (actionFilter != null && !actionFilter.isBlank()) {
			bound = bound.param("action", actionFilter);
		}
		if (actorFilter != null && !actorFilter.isBlank()) {
			bound = bound.param("actor", actorFilter);
		}
		if (from != null) {
			bound = bound.param("from", Timestamp.from(from));
		}
		if (to != null) {
			bound = bound.param("to", Timestamp.from(to));
		}
		return bound;
	}

	public List<AuditLog> findByRealmAndUser(UUID realmId, UUID userId, String username, int limit, int offset) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, actor_user_id, actor_username, action, target_type, target_id,
				       ip_address, user_agent, details, created_at
				FROM (
				    SELECT id, realm_id, actor_user_id, actor_username, action, target_type, target_id,
				           ip_address, user_agent, details, created_at
				    FROM audit_logs
				    WHERE realm_id = :realmId AND actor_user_id = :userId AND actor_user_id IS NOT NULL
				    UNION
				    SELECT id, realm_id, actor_user_id, actor_username, action, target_type, target_id,
				           ip_address, user_agent, details, created_at
				    FROM audit_logs
				    WHERE realm_id = :realmId AND target_id = :userIdStr AND target_id IS NOT NULL
				    UNION
				    SELECT id, realm_id, actor_user_id, actor_username, action, target_type, target_id,
				           ip_address, user_agent, details, created_at
				    FROM audit_logs
				    WHERE realm_id = :realmId AND actor_username = :username AND actor_username IS NOT NULL
				) user_audit_logs
				ORDER BY created_at DESC, id DESC
				LIMIT :limit OFFSET :offset
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("userIdStr", userId.toString())
				.param("username", username)
				.param("limit", limit)
				.param("offset", offset)
				.query(this::mapRow)
				.list();
	}

	public long countByRealmAndUser(UUID realmId, UUID userId, String username) {
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM (
				    SELECT id
				    FROM audit_logs
				    WHERE realm_id = :realmId AND actor_user_id = :userId AND actor_user_id IS NOT NULL
				    UNION
				    SELECT id
				    FROM audit_logs
				    WHERE realm_id = :realmId AND target_id = :userIdStr AND target_id IS NOT NULL
				    UNION
				    SELECT id
				    FROM audit_logs
				    WHERE realm_id = :realmId AND actor_username = :username AND actor_username IS NOT NULL
				) user_audit_ids
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("userIdStr", userId.toString())
				.param("username", username)
				.query(Long.class)
				.single();
	}

	public List<DailyActivityPoint> findDailyActivity(
			UUID realmId,
			LocalDate startDate,
			LocalDate endDate,
			Instant startInstant,
			Instant endExclusiveInstant
	) {
		return this.jdbcClient.sql("""
				WITH days AS (
					SELECT generate_series(
						CAST(:startDate AS date),
						CAST(:endDate AS date),
						INTERVAL '1 day'
					)::date AS day
				),
				events AS (
					SELECT
						(created_at AT TIME ZONE 'UTC')::date AS day,
						COUNT(DISTINCT COALESCE(actor_user_id::text, actor_username))
							FILTER (WHERE action IN ('LOGIN_SUCCESS', 'FEDERATED_LOGIN_SUCCESS')) AS daily_active_users,
						COUNT(*) FILTER (WHERE action IN ('LOGIN_SUCCESS', 'FEDERATED_LOGIN_SUCCESS')) AS successful_logins,
						COUNT(*) FILTER (WHERE action IN ('USER_REGISTERED', 'USER_CREATED')) AS signups,
						COUNT(*) FILTER (WHERE action IN ('LOGIN_FAILURE', 'LOGIN_LOCKED', 'FEDERATED_LOGIN_FAILURE')) AS failed_logins
					FROM audit_logs
					WHERE realm_id = :realmId
					  AND created_at >= :startInstant
					  AND created_at < :endExclusiveInstant
					  AND action IN (
						  'LOGIN_SUCCESS', 'FEDERATED_LOGIN_SUCCESS',
						  'USER_REGISTERED', 'USER_CREATED',
						  'LOGIN_FAILURE', 'LOGIN_LOCKED', 'FEDERATED_LOGIN_FAILURE'
					  )
					GROUP BY (created_at AT TIME ZONE 'UTC')::date
				)
				SELECT
					d.day,
					COALESCE(e.daily_active_users, 0) AS daily_active_users,
					COALESCE(e.successful_logins, 0) AS successful_logins,
					COALESCE(e.signups, 0) AS signups,
					COALESCE(e.failed_logins, 0) AS failed_logins
				FROM days d
				LEFT JOIN events e ON e.day = d.day
				ORDER BY d.day ASC
				""")
				.param("realmId", realmId)
				.param("startDate", startDate)
				.param("endDate", endDate)
				.param("startInstant", Timestamp.from(startInstant))
				.param("endExclusiveInstant", Timestamp.from(endExclusiveInstant))
				.query((rs, rowNum) -> new DailyActivityPoint(
						rs.getDate("day").toLocalDate(),
						rs.getLong("daily_active_users"),
						rs.getLong("successful_logins"),
						rs.getLong("signups"),
						rs.getLong("failed_logins")
				))
				.list();
	}

	private AuditLog mapRow(java.sql.ResultSet rs, int rowNum) throws java.sql.SQLException {
		return new AuditLog(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getObject("actor_user_id", UUID.class),
				rs.getString("actor_username"),
				rs.getString("action"),
				rs.getString("target_type"),
				rs.getString("target_id"),
				rs.getString("ip_address"),
				rs.getString("user_agent"),
				rs.getString("details"),
				rs.getTimestamp("created_at").toInstant()
		);
	}

}
