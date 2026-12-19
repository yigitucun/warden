package com.yigitucun.warden.token.infrastructure;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.token.domain.ActionTokenType;
import com.yigitucun.warden.token.domain.UserActionToken;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserActionTokenRepository {

	private final JdbcClient jdbcClient;

	public UserActionTokenRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public UserActionToken save(UserActionToken token) {
		UUID id = token.id() != null ? token.id() : UUID.randomUUID();
		this.jdbcClient.sql("""
				INSERT INTO user_action_tokens (
				    id, realm_id, user_id, token_type, token_hash, expires_at, used_at, created_at
				)
				VALUES (
				    :id, :realmId, :userId, :tokenType, :tokenHash, :expiresAt, :usedAt, :createdAt
				)
				""")
				.param("id", id)
				.param("realmId", token.realmId())
				.param("userId", token.userId())
				.param("tokenType", token.tokenType().name())
				.param("tokenHash", token.tokenHash())
				.param("expiresAt", Timestamp.from(token.expiresAt()))
				.param("usedAt", token.usedAt() != null ? Timestamp.from(token.usedAt()) : null)
				.param("createdAt", Timestamp.from(token.createdAt()))
				.update();
		return new UserActionToken(
				id,
				token.realmId(),
				token.userId(),
				token.tokenType(),
				token.tokenHash(),
				token.expiresAt(),
				token.usedAt(),
				token.createdAt()
		);
	}

	public Optional<UserActionToken> findByRealmIdAndTokenHash(UUID realmId, String tokenHash) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, user_id, token_type, token_hash, expires_at, used_at, created_at
				FROM user_action_tokens
				WHERE realm_id = :realmId AND token_hash = :tokenHash
				""")
				.param("realmId", realmId)
				.param("tokenHash", tokenHash)
				.query((rs, rowNum) -> {
					Timestamp usedAt = rs.getTimestamp("used_at");
					return new UserActionToken(
							rs.getObject("id", UUID.class),
							rs.getObject("realm_id", UUID.class),
							rs.getObject("user_id", UUID.class),
							ActionTokenType.valueOf(rs.getString("token_type")),
							rs.getString("token_hash"),
							rs.getTimestamp("expires_at").toInstant(),
							usedAt != null ? usedAt.toInstant() : null,
							rs.getTimestamp("created_at").toInstant()
					);
				})
				.optional();
	}

	public int invalidateUnusedForUserAndType(UUID realmId, UUID userId, ActionTokenType tokenType, Instant usedAt) {
		return this.jdbcClient.sql("""
				UPDATE user_action_tokens
				SET used_at = :usedAt
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND token_type = :tokenType
				  AND used_at IS NULL
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("tokenType", tokenType.name())
				.param("usedAt", Timestamp.from(usedAt))
				.update();
	}

	public boolean markUsedIfUnused(UUID realmId, UUID id, Instant now) {
		int updated = this.jdbcClient.sql("""
				UPDATE user_action_tokens
				SET used_at = :now
				WHERE id = :id
				  AND realm_id = :realmId
				  AND used_at IS NULL
				  AND expires_at > :now
				""")
				.param("id", id)
				.param("realmId", realmId)
				.param("now", Timestamp.from(now))
				.update();
		return updated == 1;
	}

}
