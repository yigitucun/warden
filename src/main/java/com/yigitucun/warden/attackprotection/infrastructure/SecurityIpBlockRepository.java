package com.yigitucun.warden.attackprotection.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.domain.IpBlockSource;
import com.yigitucun.warden.attackprotection.domain.SecurityIpBlock;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class SecurityIpBlockRepository {

	private final JdbcClient jdbcClient;

	public SecurityIpBlockRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public Optional<SecurityIpBlock> findActiveByRealmIdAndIp(UUID realmId, String ipAddress, Instant now) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, ip_address, reason, alert_type, source, expires_at, created_by, created_at
				FROM security_ip_blocks
				WHERE realm_id = :realmId
				  AND ip_address = :ipAddress
				  AND (expires_at IS NULL OR expires_at > :now)
				""")
				.param("realmId", realmId)
				.param("ipAddress", ipAddress)
				.param("now", Timestamp.from(now))
				.query(SecurityIpBlockRepository::mapRow)
				.optional();
	}

	public SecurityIpBlock upsert(SecurityIpBlock block) {
		UUID id = block.id() != null ? block.id() : UUID.randomUUID();
		return this.jdbcClient.sql("""
				INSERT INTO security_ip_blocks (
				    id, realm_id, ip_address, reason, alert_type, source, expires_at, created_by, created_at
				)
				VALUES (
				    :id, :realmId, :ipAddress, :reason, :alertType, :source, :expiresAt, :createdBy, :createdAt
				)
				ON CONFLICT (realm_id, ip_address) DO UPDATE SET
				    reason = EXCLUDED.reason,
				    alert_type = EXCLUDED.alert_type,
				    source = CASE WHEN security_ip_blocks.source = 'MANUAL' THEN 'MANUAL' ELSE EXCLUDED.source END,
				    expires_at = CASE
				        WHEN security_ip_blocks.source = 'MANUAL' AND security_ip_blocks.expires_at IS NULL THEN NULL
				        ELSE GREATEST(COALESCE(security_ip_blocks.expires_at, EXCLUDED.expires_at), EXCLUDED.expires_at)
				    END,
				    created_by = COALESCE(security_ip_blocks.created_by, EXCLUDED.created_by),
				    created_at = EXCLUDED.created_at
				RETURNING id, realm_id, ip_address, reason, alert_type, source, expires_at, created_by, created_at
				""")
				.param("id", id)
				.param("realmId", block.realmId())
				.param("ipAddress", block.ipAddress())
				.param("reason", block.reason())
				.param("alertType", block.alertType())
				.param("source", block.source().name())
				.param("expiresAt", block.expiresAt() != null ? Timestamp.from(block.expiresAt()) : null)
				.param("createdBy", block.createdBy())
				.param("createdAt", Timestamp.from(block.createdAt()))
				.query(SecurityIpBlockRepository::mapRow)
				.single();
	}

	public int deleteByRealmIdAndIp(UUID realmId, String ipAddress) {
		return this.jdbcClient.sql("""
				DELETE FROM security_ip_blocks
				WHERE realm_id = :realmId AND ip_address = :ipAddress
				""")
				.param("realmId", realmId)
				.param("ipAddress", ipAddress)
				.update();
	}

	public List<SecurityIpBlock> findByRealm(UUID realmId) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, ip_address, reason, alert_type, source, expires_at, created_by, created_at
				FROM security_ip_blocks
				WHERE realm_id = :realmId
				ORDER BY created_at DESC
				""")
				.param("realmId", realmId)
				.query(SecurityIpBlockRepository::mapRow)
				.list();
	}

	private static SecurityIpBlock mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp expiresAt = rs.getTimestamp("expires_at");
		return new SecurityIpBlock(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getString("ip_address"),
				rs.getString("reason"),
				rs.getString("alert_type"),
				IpBlockSource.valueOf(rs.getString("source")),
				expiresAt != null ? expiresAt.toInstant() : null,
				rs.getString("created_by"),
				rs.getTimestamp("created_at").toInstant()
		);
	}

}
