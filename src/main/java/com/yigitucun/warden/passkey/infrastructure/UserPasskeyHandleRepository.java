package com.yigitucun.warden.passkey.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.passkey.domain.UserPasskeyHandle;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserPasskeyHandleRepository {

	private final JdbcClient jdbcClient;

	public UserPasskeyHandleRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public Optional<UserPasskeyHandle> findByRealmIdAndUserId(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT realm_id, user_id, user_handle, created_at
				FROM user_passkey_handles
				WHERE realm_id = :realmId AND user_id = :userId
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query(UserPasskeyHandleRepository::mapRow)
				.optional();
	}

	public Optional<UserPasskeyHandle> findByRealmIdAndUserHandle(UUID realmId, byte[] userHandle) {
		return this.jdbcClient.sql("""
				SELECT realm_id, user_id, user_handle, created_at
				FROM user_passkey_handles
				WHERE realm_id = :realmId AND user_handle = :userHandle
				""")
				.param("realmId", realmId)
				.param("userHandle", userHandle)
				.query(UserPasskeyHandleRepository::mapRow)
				.optional();
	}

	public UserPasskeyHandle getOrCreate(UUID realmId, UUID userId, byte[] candidateHandle, Instant now) {
		this.jdbcClient.sql("""
				INSERT INTO user_passkey_handles (realm_id, user_id, user_handle, created_at)
				VALUES (:realmId, :userId, :userHandle, :createdAt)
				ON CONFLICT (realm_id, user_id) DO NOTHING
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("userHandle", candidateHandle)
				.param("createdAt", Timestamp.from(now))
				.update();
		return findByRealmIdAndUserId(realmId, userId)
				.orElseThrow(() -> new IllegalStateException(
						"Failed to load user passkey handle for user: " + userId));
	}

	private static UserPasskeyHandle mapRow(ResultSet rs, int rowNum) throws SQLException {
		return new UserPasskeyHandle(
				rs.getObject("realm_id", UUID.class),
				rs.getObject("user_id", UUID.class),
				rs.getBytes("user_handle"),
				rs.getTimestamp("created_at").toInstant()
		);
	}

}
