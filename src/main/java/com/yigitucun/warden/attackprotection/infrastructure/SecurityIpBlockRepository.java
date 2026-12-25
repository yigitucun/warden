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

	public SecurityIpBlock upsertManual(SecurityIpBlock block) {
		UUID id = block.id() != null ? block.id() : UUID.randomUUID();
		return this.jdbcClient.sql("""
				INSERT INTO security_ip_blocks (
				    id, realm_id, ip_address, reason, alert_type, source, expires_at, created_by, created_at
				)
				VALUES (
				    :id, :realmId, :ipAddress, :reason, :alertType, 'MANUAL', :expiresAt, :createdBy, :createdAt
				)
				ON CONFLICT (realm_id, ip_address) DO UPDATE SET
				    reason = EXCLUDED.reason,
				    alert_type = EXCLUDED.alert_type,
				    source = 'MANUAL',
				    expires_at = EXCLUDED.expires_at,
				    created_by = EXCLUDED.created_by,
				    created_at = EXCLUDED.created_at
				RETURNING id, realm_id, ip_address, reason, alert_type, source, expires_at, created_by, created_at
				""")
				.param("id", id)
				.param("realmId", block.realmId())
				.param("ipAddress", block.ipAddress())
				.param("reason", block.reason())
				.param("alertType", block.alertType())
				.param("expiresAt", block.expiresAt() != null ? Timestamp.from(block.expiresAt()) : null)
				.param("createdBy", block.createdBy())
				.param("createdAt", Timestamp.from(block.createdAt()))
				.query(SecurityIpBlockRepository::mapRow)
				.single();
	}

	public Optional<SecurityIpBlock> findByRealmIdAndId(UUID realmId, UUID id) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, ip_address, reason, alert_type, source, expires_at, created_by, created_at
				FROM security_ip_blocks
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("realmId", realmId)
				.param("id", id)
				.query(SecurityIpBlockRepository::mapRow)
				.optional();
	}

	public int deleteByRealmIdAndId(UUID realmId, UUID id) {
		return this.jdbcClient.sql("""
				DELETE FROM security_ip_blocks
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("realmId", realmId)
				.param("id", id)
				.update();
	}

	public long countActiveByRealm(UUID realmId, Instant now) {
		Long count = this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM security_ip_blocks
				WHERE realm_id = :realmId
				  AND (expires_at IS NULL OR expires_at > :now)
				""")
				.param("realmId", realmId)
				.param("now", Timestamp.from(now))
				.query(Long.class)
				.single();
		return count != null ? count : 0L;
	}

	public long countByRealm(UUID realmId, String searchQuery, IpBlockSource source, boolean activeOnly, Instant now) {
		StringBuilder sql = new StringBuilder("""
				SELECT COUNT(*)
				FROM security_ip_blocks
				WHERE realm_id = :realmId
				""");
		appendFilters(sql, searchQuery, source, activeOnly);
		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString())
				.param("realmId", realmId);
		spec = bindFilterParams(spec, searchQuery, source, activeOnly, now);
		Long count = spec.query(Long.class).single();
		return count != null ? count : 0L;
	}

	public List<SecurityIpBlock> findPageByRealm(
			UUID realmId,
			String searchQuery,
			IpBlockSource source,
			boolean activeOnly,
			Instant now,
			int limit,
			int offset
	) {
		StringBuilder sql = new StringBuilder("""
				SELECT id, realm_id, ip_address, reason, alert_type, source, expires_at, created_by, created_at
				FROM security_ip_blocks
				WHERE realm_id = :realmId
				""");
		appendFilters(sql, searchQuery, source, activeOnly);
		sql.append("""
				 ORDER BY CASE WHEN expires_at IS NULL OR expires_at > :orderNow THEN 0 ELSE 1 END ASC,
				          created_at DESC, id DESC
				 LIMIT :limit OFFSET :offset
				""");
		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString())
				.param("realmId", realmId)
				.param("orderNow", Timestamp.from(now))
				.param("limit", limit)
				.param("offset", offset);
		spec = bindFilterParams(spec, searchQuery, source, activeOnly, now);
		return spec.query(SecurityIpBlockRepository::mapRow).list();
	}

	private static void appendFilters(
			StringBuilder sql,
			String searchQuery,
			IpBlockSource source,
			boolean activeOnly
	) {
		if (source != null) {
			sql.append(" AND source = :source");
		}
		if (activeOnly) {
			sql.append(" AND (expires_at IS NULL OR expires_at > :now)");
		}
		if (searchQuery != null && !searchQuery.isBlank()) {
			sql.append(" AND (ip_address ILIKE :pattern ESCAPE '\\' OR COALESCE(reason, '') ILIKE :pattern ESCAPE '\\')");
		}
	}

	private static JdbcClient.StatementSpec bindFilterParams(
			JdbcClient.StatementSpec spec,
			String searchQuery,
			IpBlockSource source,
			boolean activeOnly,
			Instant now
	) {
		JdbcClient.StatementSpec bound = spec;
		if (source != null) {
			bound = bound.param("source", source.name());
		}
		if (activeOnly) {
			bound = bound.param("now", Timestamp.from(now));
		}
		if (searchQuery != null && !searchQuery.isBlank()) {
			bound = bound.param("pattern", "%" + escapeLike(searchQuery.trim()) + "%");
		}
		return bound;
	}

	private static String escapeLike(String raw) {
		return raw.replace("\\", "\\\\")
				.replace("%", "\\%")
				.replace("_", "\\_");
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
