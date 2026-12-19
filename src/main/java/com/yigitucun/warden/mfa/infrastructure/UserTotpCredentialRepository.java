package com.yigitucun.warden.mfa.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.mfa.domain.UserTotpCredential;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserTotpCredentialRepository {

	private final JdbcClient jdbcClient;

	public UserTotpCredentialRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public Optional<UserTotpCredential> findByRealmIdAndUserId(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT user_id, realm_id, encrypted_secret, enabled, last_used_time_step, created_at, verified_at
				FROM user_totp_credentials
				WHERE realm_id = :realmId AND user_id = :userId
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query(UserTotpCredentialRepository::mapRow)
				.optional();
	}

	public void upsertPending(UUID realmId, UUID userId, String encryptedSecret, Instant now) {
		this.jdbcClient.sql("""
				INSERT INTO user_totp_credentials (
				    user_id, realm_id, encrypted_secret, enabled, last_used_time_step, created_at, verified_at
				)
				VALUES (
				    :userId, :realmId, :encryptedSecret, FALSE, NULL, :createdAt, NULL
				)
				ON CONFLICT (user_id) DO UPDATE SET
				    realm_id = EXCLUDED.realm_id,
				    encrypted_secret = EXCLUDED.encrypted_secret,
				    enabled = FALSE,
				    last_used_time_step = NULL,
				    created_at = EXCLUDED.created_at,
				    verified_at = NULL
				WHERE user_totp_credentials.realm_id = :realmId
				""")
				.param("userId", userId)
				.param("realmId", realmId)
				.param("encryptedSecret", encryptedSecret)
				.param("createdAt", Timestamp.from(now))
				.update();
	}

	public boolean activate(UUID realmId, UUID userId, long usedTimeStep, Instant verifiedAt) {
		int updated = this.jdbcClient.sql("""
				UPDATE user_totp_credentials
				SET enabled = TRUE,
				    last_used_time_step = :usedTimeStep,
				    verified_at = :verifiedAt
				WHERE realm_id = :realmId
				  AND user_id = :userId
				""")
				.param("usedTimeStep", usedTimeStep)
				.param("verifiedAt", Timestamp.from(verifiedAt))
				.param("realmId", realmId)
				.param("userId", userId)
				.update();
		return updated == 1;
	}

	public boolean advanceLastUsedTimeStep(UUID realmId, UUID userId, long usedTimeStep) {
		int updated = this.jdbcClient.sql("""
				UPDATE user_totp_credentials
				SET last_used_time_step = :usedTimeStep
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND enabled = TRUE
				  AND (last_used_time_step IS NULL OR last_used_time_step < :usedTimeStep)
				""")
				.param("usedTimeStep", usedTimeStep)
				.param("realmId", realmId)
				.param("userId", userId)
				.update();
		return updated == 1;
	}

	public int deletePendingByRealmIdAndUserId(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				DELETE FROM user_totp_credentials
				WHERE realm_id = :realmId AND user_id = :userId AND enabled = FALSE
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.update();
	}

	public int deleteByRealmIdAndUserId(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				DELETE FROM user_totp_credentials
				WHERE realm_id = :realmId AND user_id = :userId
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.update();
	}

	private static UserTotpCredential mapRow(ResultSet rs, int rowNum) throws SQLException {
		long rawStep = rs.getLong("last_used_time_step");
		Long lastUsedStep = rs.wasNull() ? null : rawStep;
		Timestamp verifiedAt = rs.getTimestamp("verified_at");
		return new UserTotpCredential(
				rs.getObject("user_id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getString("encrypted_secret"),
				rs.getBoolean("enabled"),
				lastUsedStep,
				rs.getTimestamp("created_at").toInstant(),
				verifiedAt != null ? verifiedAt.toInstant() : null
		);
	}

}
