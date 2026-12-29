package com.yigitucun.warden.credential.infrastructure;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserPasswordHistoryRepository {

	private final JdbcClient jdbcClient;

	public UserPasswordHistoryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public void insert(UUID realmId, UUID userId, String passwordHash, Instant createdAt) {
		this.jdbcClient.sql("""
				INSERT INTO user_password_history (realm_id, user_id, password_hash, created_at)
				VALUES (:realmId, :userId, :passwordHash, :createdAt)
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("passwordHash", passwordHash)
				.param("createdAt", Timestamp.from(createdAt))
				.update();
	}

	public List<String> findRecentHashes(UUID realmId, UUID userId, int limit) {
		if (limit <= 0) {
			return List.of();
		}
		return this.jdbcClient.sql("""
				SELECT password_hash
				FROM user_password_history
				WHERE realm_id = :realmId AND user_id = :userId
				ORDER BY created_at DESC, id DESC
				LIMIT :limit
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("limit", limit)
				.query(String.class)
				.list();
	}

	public int pruneToRecent(UUID realmId, UUID userId, int keepCount) {
		int safeKeep = Math.max(0, keepCount);
		if (safeKeep == 0) {
			return deleteAllByRealmIdAndUserId(realmId, userId);
		}
		return this.jdbcClient.sql("""
				DELETE FROM user_password_history
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND id NOT IN (
				      SELECT id
				      FROM user_password_history
				      WHERE realm_id = :realmId AND user_id = :userId
				      ORDER BY created_at DESC, id DESC
				      LIMIT :keepCount
				  )
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("keepCount", safeKeep)
				.update();
	}

	public int deleteAllByRealmIdAndUserId(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				DELETE FROM user_password_history
				WHERE realm_id = :realmId AND user_id = :userId
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.update();
	}

}
