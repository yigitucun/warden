package com.yigitucun.warden.passwordless.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.passwordless.domain.PasswordlessChallenge;
import com.yigitucun.warden.passwordless.domain.PasswordlessChallengePurpose;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class PasswordlessChallengeRepository {

	private final JdbcClient jdbcClient;

	public PasswordlessChallengeRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public PasswordlessChallenge insert(PasswordlessChallenge challenge) {
		UUID id = challenge.id() != null ? challenge.id() : UUID.randomUUID();
		this.jdbcClient.sql("""
				INSERT INTO passwordless_login_challenges (
				    id, realm_id, user_id, purpose, secret_hash, salt,
				    attempt_count, max_attempts, expires_at, consumed_at, last_sent_at, created_at
				)
				VALUES (
				    :id, :realmId, :userId, :purpose, :secretHash, :salt,
				    :attemptCount, :maxAttempts, :expiresAt, :consumedAt, :lastSentAt, :createdAt
				)
				""")
				.param("id", id)
				.param("realmId", challenge.realmId())
				.param("userId", challenge.userId())
				.param("purpose", challenge.purpose().name())
				.param("secretHash", challenge.secretHash())
				.param("salt", challenge.salt())
				.param("attemptCount", challenge.attemptCount())
				.param("maxAttempts", challenge.maxAttempts())
				.param("expiresAt", Timestamp.from(challenge.expiresAt()))
				.param("consumedAt", challenge.consumedAt() != null ? Timestamp.from(challenge.consumedAt()) : null)
				.param("lastSentAt", Timestamp.from(challenge.lastSentAt()))
				.param("createdAt", Timestamp.from(challenge.createdAt()))
				.update();
		return new PasswordlessChallenge(
				id,
				challenge.realmId(),
				challenge.userId(),
				challenge.purpose(),
				challenge.secretHash(),
				challenge.salt(),
				challenge.attemptCount(),
				challenge.maxAttempts(),
				challenge.expiresAt(),
				challenge.consumedAt(),
				challenge.lastSentAt(),
				challenge.createdAt()
		);
	}

	public Optional<PasswordlessChallenge> findLatestActive(
			UUID realmId,
			UUID userId,
			PasswordlessChallengePurpose purpose
	) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, user_id, purpose, secret_hash, salt,
				       attempt_count, max_attempts, expires_at, consumed_at, last_sent_at, created_at
				FROM passwordless_login_challenges
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND purpose = :purpose
				  AND consumed_at IS NULL
				ORDER BY created_at DESC, id DESC
				LIMIT 1
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("purpose", purpose.name())
				.query(PasswordlessChallengeRepository::mapRow)
				.optional();
	}

	public Optional<PasswordlessChallenge> findLatest(
			UUID realmId,
			UUID userId,
			PasswordlessChallengePurpose purpose
	) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, user_id, purpose, secret_hash, salt,
				       attempt_count, max_attempts, expires_at, consumed_at, last_sent_at, created_at
				FROM passwordless_login_challenges
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND purpose = :purpose
				ORDER BY created_at DESC, id DESC
				LIMIT 1
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("purpose", purpose.name())
				.query(PasswordlessChallengeRepository::mapRow)
				.optional();
	}

	public Optional<PasswordlessChallenge> findByRealmAndMagicLinkHash(UUID realmId, String secretHash) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, user_id, purpose, secret_hash, salt,
				       attempt_count, max_attempts, expires_at, consumed_at, last_sent_at, created_at
				FROM passwordless_login_challenges
				WHERE realm_id = :realmId
				  AND purpose = 'LOGIN_MAGIC_LINK'
				  AND secret_hash = :secretHash
				""")
				.param("realmId", realmId)
				.param("secretHash", secretHash)
				.query(PasswordlessChallengeRepository::mapRow)
				.optional();
	}

	public int invalidateOpenChallenges(
			UUID realmId,
			UUID userId,
			PasswordlessChallengePurpose purpose,
			Instant now
	) {
		return this.jdbcClient.sql("""
				UPDATE passwordless_login_challenges
				SET consumed_at = :now
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND purpose = :purpose
				  AND consumed_at IS NULL
				""")
				.param("now", Timestamp.from(now))
				.param("realmId", realmId)
				.param("userId", userId)
				.param("purpose", purpose.name())
				.update();
	}

	public int incrementAttemptsAndInvalidateIfExhausted(UUID realmId, UUID id, Instant now) {
		return this.jdbcClient.sql("""
				UPDATE passwordless_login_challenges
				SET attempt_count = attempt_count + 1,
				    consumed_at = CASE WHEN attempt_count + 1 >= max_attempts THEN :now ELSE consumed_at END
				WHERE realm_id = :realmId
				  AND id = :id
				  AND consumed_at IS NULL
				""")
				.param("now", Timestamp.from(now))
				.param("realmId", realmId)
				.param("id", id)
				.update();
	}

	/**
	 * Atomically consumes a challenge by ID if it is unused, unexpired, and has remaining attempts.
	 */
	public Optional<PasswordlessChallenge> consumeIfValidReturning(UUID realmId, UUID id, Instant now) {
		Timestamp ts = Timestamp.from(now);
		return this.jdbcClient.sql("""
				UPDATE passwordless_login_challenges
				SET consumed_at = :now
				WHERE realm_id = :realmId
				  AND id = :id
				  AND consumed_at IS NULL
				  AND expires_at > :now
				  AND attempt_count < max_attempts
				RETURNING id, realm_id, user_id, purpose, secret_hash, salt,
				          attempt_count, max_attempts, expires_at, consumed_at, last_sent_at, created_at
				""")
				.param("now", ts)
				.param("realmId", realmId)
				.param("id", id)
				.query(PasswordlessChallengeRepository::mapRow)
				.optional();
	}

	/**
	 * Atomically consumes a magic link token by realm and SHA-256 hash if unused and unexpired.
	 */
	public Optional<PasswordlessChallenge> consumeMagicLinkReturning(UUID realmId, String secretHash, Instant now) {
		Timestamp ts = Timestamp.from(now);
		return this.jdbcClient.sql("""
				UPDATE passwordless_login_challenges
				SET consumed_at = :now
				WHERE realm_id = :realmId
				  AND purpose = 'LOGIN_MAGIC_LINK'
				  AND secret_hash = :secretHash
				  AND consumed_at IS NULL
				  AND expires_at > :now
				  AND attempt_count < max_attempts
				RETURNING id, realm_id, user_id, purpose, secret_hash, salt,
				          attempt_count, max_attempts, expires_at, consumed_at, last_sent_at, created_at
				""")
				.param("now", ts)
				.param("realmId", realmId)
				.param("secretHash", secretHash)
				.query(PasswordlessChallengeRepository::mapRow)
				.optional();
	}

	private static PasswordlessChallenge mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp consumed = rs.getTimestamp("consumed_at");
		return new PasswordlessChallenge(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getObject("user_id", UUID.class),
				PasswordlessChallengePurpose.valueOf(rs.getString("purpose")),
				rs.getString("secret_hash"),
				rs.getString("salt"),
				rs.getInt("attempt_count"),
				rs.getInt("max_attempts"),
				rs.getTimestamp("expires_at").toInstant(),
				consumed != null ? consumed.toInstant() : null,
				rs.getTimestamp("last_sent_at").toInstant(),
				rs.getTimestamp("created_at").toInstant()
		);
	}

}
