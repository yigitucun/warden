package com.yigitucun.warden.forwardauth.infrastructure;

import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.forwardauth.domain.RealmForwardAuth;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class RealmForwardAuthRepository {

	private final JdbcClient jdbcClient;

	public RealmForwardAuthRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public Optional<RealmForwardAuth> findByRealmId(UUID realmId) {
		return this.jdbcClient.sql("""
				SELECT realm_id, enabled, allowed_hosts, updated_at
				FROM realm_forward_auth
				WHERE realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(RealmForwardAuthRepository::mapRow)
				.optional();
	}

	public RealmForwardAuth save(RealmForwardAuth config) {
		String[] hostsArray = config.allowedHosts().toArray(String[]::new);
		this.jdbcClient.sql("""
				INSERT INTO realm_forward_auth (realm_id, enabled, allowed_hosts, updated_at)
				VALUES (:realmId, :enabled, :allowedHosts, :updatedAt)
				ON CONFLICT (realm_id) DO UPDATE SET
				    enabled = EXCLUDED.enabled,
				    allowed_hosts = EXCLUDED.allowed_hosts,
				    updated_at = EXCLUDED.updated_at
				""")
				.param("realmId", config.realmId())
				.param("enabled", config.enabled())
				.param("allowedHosts", hostsArray)
				.param("updatedAt", Timestamp.from(config.updatedAt()))
				.update();
		return config;
	}

	public void deleteByRealmId(UUID realmId) {
		this.jdbcClient.sql("DELETE FROM realm_forward_auth WHERE realm_id = :realmId")
				.param("realmId", realmId)
				.update();
	}

	private static RealmForwardAuth mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp updatedAt = rs.getTimestamp("updated_at");
		List<String> hosts = readStringArray(rs.getArray("allowed_hosts"));
		return new RealmForwardAuth(
				rs.getObject("realm_id", UUID.class),
				rs.getBoolean("enabled"),
				hosts,
				updatedAt != null ? updatedAt.toInstant() : Instant.EPOCH
		);
	}

	private static List<String> readStringArray(Array sqlArray) throws SQLException {
		if (sqlArray == null) {
			return List.of();
		}
		Object raw = sqlArray.getArray();
		if (!(raw instanceof Object[] items)) {
			return List.of();
		}
		List<String> result = new ArrayList<>(items.length);
		for (Object item : items) {
			if (item != null) {
				result.add(item.toString());
			}
		}
		return List.copyOf(result);
	}

}
