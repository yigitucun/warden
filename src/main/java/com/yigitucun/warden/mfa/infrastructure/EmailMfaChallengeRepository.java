package com.yigitucun.warden.mfa.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.mfa.domain.EmailMfaChallenge;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class EmailMfaChallengeRepository {

	private final JdbcClient jdbcClient;

	public EmailMfaChallengeRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public EmailMfaChallenge insert(EmailMfaChallenge challenge) {
		UUID id = challenge.id() != null ? challenge.id() : UUID.randomUUID();
		this.jdbcClient.sql("""
				INSERT INTO email_mfa_challenges (
					id, realm_id, user_id, code_hash, salt,
					attempt_count, max_attempts, expires_at, consumed_at, last_sent_at, created_at
				)
				VALUES (
					:id, :realmId, :userId, :codeHash, :salt,
					:attemptCount, :maxAttempts, :expiresAt, :consumedAt, :lastSentAt, :createdAt
				)
				""")
				.param("id", id)
				.param("realmId", challenge.realmId())
				.param("userId", challenge.userId())
				.param("codeHash", challenge.codeHash())
				.param("salt", challenge.salt())
				.param("attemptCount", challenge.attemptCount())
				.param("maxAttempts", challenge.maxAttempts())
				.param("expiresAt", Timestamp.from(challenge.expiresAt()))
				.param("consumedAt", challenge.consumedAt() != null ? Timestamp.from(challenge.consumedAt()) : null)
				.param("lastSentAt", Timestamp.from(challenge.lastSentAt()))
				.param("createdAt", Timestamp.from(challenge.createdAt()))
				.update();
		return new EmailMfaChallenge(
				id,
				challenge.realmId(),
				challenge.userId(),
				challenge.codeHash(),
				challenge.salt(),
				challenge.attemptCount(),
				challenge.maxAttempts(),
				challenge.expiresAt(),
				challenge.consumedAt(),
				challenge.lastSentAt(),
				challenge.createdAt()
		);
	}

	public Optional<EmailMfaChallenge> findLatestActive(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, user_id, code_hash, salt,
				       attempt_count, max_attempts, expires_at, consumed_at, last_sent_at, created_at
				FROM email_mfa_challenges
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND consumed_at IS NULL
				ORDER BY created_at DESC, id DESC
				LIMIT 1
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query(EmailMfaChallengeRepository::mapRow)
				.optional();
	}

	public Optional<EmailMfaChallenge> findLatest(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, user_id, code_hash, salt,
				       attempt_count, max_attempts, expires_at, consumed_at, last_sent_at, created_at
				FROM email_mfa_challenges
				WHERE realm_id = :realmId
				  AND user_id = :userId
				ORDER BY created_at DESC, id DESC
				LIMIT 1
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query(EmailMfaChallengeRepository::mapRow)
				.optional();
	}

	public int invalidateOpenChallenges(UUID realmId, UUID userId, Instant now) {
		return this.jdbcClient.sql("""
				UPDATE email_mfa_challenges
				SET consumed_at = :now
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND consumed_at IS NULL
				""")
				.param("now", Timestamp.from(now))
				.param("realmId", realmId)
				.param("userId", userId)
				.update();
	}

	public int incrementAttemptsAndInvalidateIfExhausted(UUID realmId, UUID id, Instant now) {
		return this.jdbcClient.sql("""
				UPDATE email_mfa_challenges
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

	public boolean consumeIfValid(UUID realmId, UUID id, Instant now) {
		Timestamp ts = Timestamp.from(now);
		int updated = this.jdbcClient.sql("""
				UPDATE email_mfa_challenges
				SET consumed_at = :now
				WHERE realm_id = :realmId
				  AND id = :id
				  AND consumed_at IS NULL
				  AND expires_at > :now
				  AND attempt_count < max_attempts
				""")
				.param("now", ts)
				.param("realmId", realmId)
				.param("id", id)
				.update();
		return updated == 1;
	}

	private static EmailMfaChallenge mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp consumed = rs.getTimestamp("consumed_at");
		return new EmailMfaChallenge(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getObject("user_id", UUID.class),
				rs.getString("code_hash"),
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
