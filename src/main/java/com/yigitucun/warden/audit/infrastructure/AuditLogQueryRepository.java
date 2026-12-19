package com.yigitucun.warden.audit.infrastructure;

import java.util.List;
import java.util.UUID;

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
		if (actionFilter != null && !actionFilter.isBlank()) {
			return this.jdbcClient.sql("""
					SELECT id, realm_id, actor_user_id, actor_username, action, target_type, target_id,
					       ip_address, user_agent, details, created_at
					FROM audit_logs
					WHERE realm_id = :realmId AND action = :action
					ORDER BY created_at DESC, id DESC
					LIMIT :limit OFFSET :offset
					""")
					.param("realmId", realmId)
					.param("action", actionFilter)
					.param("limit", limit)
					.param("offset", offset)
					.query(this::mapRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT id, realm_id, actor_user_id, actor_username, action, target_type, target_id,
				       ip_address, user_agent, details, created_at
				FROM audit_logs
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

	public long countByRealm(UUID realmId, String actionFilter) {
		if (actionFilter != null && !actionFilter.isBlank()) {
			return this.jdbcClient.sql("""
					SELECT COUNT(*)
					FROM audit_logs
					WHERE realm_id = :realmId AND action = :action
					""")
					.param("realmId", realmId)
					.param("action", actionFilter)
					.query(Long.class)
					.single();
		}
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM audit_logs
				WHERE realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(Long.class)
				.single();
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
