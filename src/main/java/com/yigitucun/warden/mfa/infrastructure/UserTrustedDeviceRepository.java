package com.yigitucun.warden.mfa.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.mfa.domain.UserTrustedDevice;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserTrustedDeviceRepository {

	private final JdbcClient jdbcClient;

	public UserTrustedDeviceRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public UserTrustedDevice insert(
			UUID realmId,
			UUID userId,
			String tokenHash,
			String deviceLabel,
			String userAgent,
			String ipAddress,
			Instant now,
			Instant expiresAt
	) {
		return this.jdbcClient.sql("""
				INSERT INTO user_trusted_devices (
				    realm_id, user_id, token_hash, device_label, user_agent, ip_address,
				    created_at, last_used_at, expires_at, revoked_at
				)
				VALUES (
				    :realmId, :userId, :tokenHash, :deviceLabel, :userAgent, :ipAddress,
				    :createdAt, :lastUsedAt, :expiresAt, NULL
				)
				RETURNING id, realm_id, user_id, token_hash, device_label, user_agent, ip_address,
				          created_at, last_used_at, expires_at, revoked_at
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("tokenHash", tokenHash)
				.param("deviceLabel", deviceLabel)
				.param("userAgent", userAgent)
				.param("ipAddress", ipAddress)
				.param("createdAt", Timestamp.from(now))
				.param("lastUsedAt", Timestamp.from(now))
				.param("expiresAt", Timestamp.from(expiresAt))
				.query(UserTrustedDeviceRepository::mapRow)
				.single();
	}

	public Optional<UserTrustedDevice> findActiveByRealmIdAndUserIdAndTokenHash(
			UUID realmId,
			UUID userId,
			String tokenHash,
			Instant now
	) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, user_id, token_hash, device_label, user_agent, ip_address,
				       created_at, last_used_at, expires_at, revoked_at
				FROM user_trusted_devices
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND token_hash = :tokenHash
				  AND revoked_at IS NULL
				  AND expires_at > :now
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("tokenHash", tokenHash)
				.param("now", Timestamp.from(now))
				.query(UserTrustedDeviceRepository::mapRow)
				.optional();
	}

	public List<UserTrustedDevice> findActiveByRealmIdAndUserId(UUID realmId, UUID userId, Instant now) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, user_id, token_hash, device_label, user_agent, ip_address,
				       created_at, last_used_at, expires_at, revoked_at
				FROM user_trusted_devices
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND revoked_at IS NULL
				  AND expires_at > :now
				ORDER BY last_used_at DESC, created_at DESC
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("now", Timestamp.from(now))
				.query(UserTrustedDeviceRepository::mapRow)
				.list();
	}

	public boolean touchLastUsed(UUID realmId, UUID userId, UUID deviceId, Instant now) {
		int updated = this.jdbcClient.sql("""
				UPDATE user_trusted_devices
				SET last_used_at = :now
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND id = :deviceId
				  AND revoked_at IS NULL
				  AND expires_at > :now
				""")
				.param("now", Timestamp.from(now))
				.param("realmId", realmId)
				.param("userId", userId)
				.param("deviceId", deviceId)
				.update();
		return updated == 1;
	}

	public boolean revokeOne(UUID realmId, UUID userId, UUID deviceId, Instant now) {
		int updated = this.jdbcClient.sql("""
				UPDATE user_trusted_devices
				SET revoked_at = :now
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND id = :deviceId
				  AND revoked_at IS NULL
				""")
				.param("now", Timestamp.from(now))
				.param("realmId", realmId)
				.param("userId", userId)
				.param("deviceId", deviceId)
				.update();
		return updated == 1;
	}

	public int revokeAllForUser(UUID realmId, UUID userId, Instant now) {
		return this.jdbcClient.sql("""
				UPDATE user_trusted_devices
				SET revoked_at = :now
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND revoked_at IS NULL
				""")
				.param("now", Timestamp.from(now))
				.param("realmId", realmId)
				.param("userId", userId)
				.update();
	}

	private static UserTrustedDevice mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp revokedAt = rs.getTimestamp("revoked_at");
		return new UserTrustedDevice(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getObject("user_id", UUID.class),
				rs.getString("token_hash"),
				rs.getString("device_label"),
				rs.getString("user_agent"),
				rs.getString("ip_address"),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("last_used_at").toInstant(),
				rs.getTimestamp("expires_at").toInstant(),
				revokedAt != null ? revokedAt.toInstant() : null
		);
	}

}
