package com.yigitucun.warden.mfa.infrastructure;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserRecoveryCodeRepository {

	private final JdbcClient jdbcClient;

	public UserRecoveryCodeRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public void replaceCodesForUser(UUID realmId, UUID userId, List<String> codeHashes, Instant createdAt) {
		deleteAllByRealmIdAndUserId(realmId, userId);
		Timestamp ts = Timestamp.from(createdAt);
		for (String hash : codeHashes) {
			this.jdbcClient.sql("""
					INSERT INTO user_recovery_codes (id, realm_id, user_id, code_hash, used_at, created_at)
					VALUES (:id, :realmId, :userId, :codeHash, NULL, :createdAt)
					""")
					.param("id", UUID.randomUUID())
					.param("realmId", realmId)
					.param("userId", userId)
					.param("codeHash", hash)
					.param("createdAt", ts)
					.update();
		}
	}

	public boolean consumeCode(UUID realmId, UUID userId, String codeHash, Instant usedAt) {
		int updated = this.jdbcClient.sql("""
				UPDATE user_recovery_codes
				SET used_at = :usedAt
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND code_hash = :codeHash
				  AND used_at IS NULL
				""")
				.param("usedAt", Timestamp.from(usedAt))
				.param("realmId", realmId)
				.param("userId", userId)
				.param("codeHash", codeHash)
				.update();
		return updated == 1;
	}

	public long countUnusedByRealmIdAndUserId(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM user_recovery_codes
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND used_at IS NULL
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query(Long.class)
				.single();
	}

	public int deleteAllByRealmIdAndUserId(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				DELETE FROM user_recovery_codes
				WHERE realm_id = :realmId AND user_id = :userId
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.update();
	}

}
