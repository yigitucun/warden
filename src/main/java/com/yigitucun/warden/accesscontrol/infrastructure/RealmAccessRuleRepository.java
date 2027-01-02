package com.yigitucun.warden.accesscontrol.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.accesscontrol.domain.AccessRuleMatchType;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleType;
import com.yigitucun.warden.accesscontrol.domain.RealmAccessRule;
import org.jspecify.annotations.Nullable;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class RealmAccessRuleRepository {

	private final JdbcClient jdbcClient;

	public RealmAccessRuleRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public List<RealmAccessRule> findByRealm(
			UUID realmId,
			@Nullable AccessRuleType ruleType,
			@Nullable AccessRuleMatchType matchType
	) {
		StringBuilder sql = new StringBuilder("""
				SELECT id, realm_id, rule_type, match_type, value, reason, created_at
				FROM realm_access_rules
				WHERE realm_id = :realmId
				""");
		if (ruleType != null) {
			sql.append(" AND rule_type = :ruleType");
		}
		if (matchType != null) {
			sql.append(" AND match_type = :matchType");
		}
		sql.append(" ORDER BY rule_type ASC, match_type ASC, value ASC, id ASC");

		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString())
				.param("realmId", realmId);
		if (ruleType != null) {
			spec = spec.param("ruleType", ruleType.name());
		}
		if (matchType != null) {
			spec = spec.param("matchType", matchType.name());
		}
		return spec.query(RealmAccessRuleRepository::mapRow).list();
	}

	public Optional<RealmAccessRule> findByRealmIdAndId(UUID realmId, UUID ruleId) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, rule_type, match_type, value, reason, created_at
				FROM realm_access_rules
				WHERE realm_id = :realmId AND id = :ruleId
				""")
				.param("realmId", realmId)
				.param("ruleId", ruleId)
				.query(RealmAccessRuleRepository::mapRow)
				.optional();
	}

	public boolean existsExact(
			UUID realmId,
			AccessRuleType ruleType,
			AccessRuleMatchType matchType,
			String value
	) {
		Long count = this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM realm_access_rules
				WHERE realm_id = :realmId
				  AND rule_type = :ruleType
				  AND match_type = :matchType
				  AND value = :value
				""")
				.param("realmId", realmId)
				.param("ruleType", ruleType.name())
				.param("matchType", matchType.name())
				.param("value", value)
				.query(Long.class)
				.single();
		return count != null && count > 0;
	}

	public RealmAccessRule insert(
			UUID realmId,
			AccessRuleType ruleType,
			AccessRuleMatchType matchType,
			String value,
			@Nullable String reason,
			Instant createdAt
	) {
		return this.jdbcClient.sql("""
				INSERT INTO realm_access_rules (realm_id, rule_type, match_type, value, reason, created_at)
				VALUES (:realmId, :ruleType, :matchType, :value, :reason, :createdAt)
				RETURNING id, realm_id, rule_type, match_type, value, reason, created_at
				""")
				.param("realmId", realmId)
				.param("ruleType", ruleType.name())
				.param("matchType", matchType.name())
				.param("value", value)
				.param("reason", reason)
				.param("createdAt", Timestamp.from(createdAt))
				.query(RealmAccessRuleRepository::mapRow)
				.single();
	}

	public Optional<RealmAccessRule> updateReason(UUID realmId, UUID ruleId, @Nullable String reason) {
		return this.jdbcClient.sql("""
				UPDATE realm_access_rules
				SET reason = :reason
				WHERE realm_id = :realmId AND id = :ruleId
				RETURNING id, realm_id, rule_type, match_type, value, reason, created_at
				""")
				.param("realmId", realmId)
				.param("ruleId", ruleId)
				.param("reason", reason)
				.query(RealmAccessRuleRepository::mapRow)
				.optional();
	}

	public int deleteByRealmIdAndId(UUID realmId, UUID ruleId) {
		return this.jdbcClient.sql("""
				DELETE FROM realm_access_rules
				WHERE realm_id = :realmId AND id = :ruleId
				""")
				.param("realmId", realmId)
				.param("ruleId", ruleId)
				.update();
	}

	private static RealmAccessRule mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp createdAt = rs.getTimestamp("created_at");
		return new RealmAccessRule(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				AccessRuleType.parse(rs.getString("rule_type")),
				AccessRuleMatchType.parse(rs.getString("match_type")),
				rs.getString("value"),
				rs.getString("reason"),
				createdAt != null ? createdAt.toInstant() : Instant.EPOCH
		);
	}

}
