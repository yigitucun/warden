package com.yigitucun.warden.attackprotection.infrastructure;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/**
 * Multi-node PostgreSQL replay store for consumed ALTCHA Proof-of-Work challenges.
 *
 * <p>Stores only deterministic SHA-256 hex challenge hashes scoped by {@code (realm_id, challenge_hash)}
 * so replays are rejected atomically across nodes and restarts without Redis.
 */
@Repository
public class AltchaReplayRepository {

	private final JdbcClient jdbcClient;

	public AltchaReplayRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	/**
	 * Atomically marks a challenge as consumed using {@code INSERT ... ON CONFLICT DO NOTHING}.
	 *
	 * @return {@code true} if the challenge had never been consumed before, {@code false} on replay.
	 */
	public boolean markConsumedIfUnused(UUID realmId, String challengeHash, Instant expiresAt, Instant now) {
		int affected = this.jdbcClient.sql("""
				INSERT INTO altcha_consumed_challenges (realm_id, challenge_hash, expires_at, created_at)
				VALUES (:realmId, :challengeHash, :expiresAt, :now)
				ON CONFLICT (realm_id, challenge_hash) DO NOTHING
				""")
				.param("realmId", realmId)
				.param("challengeHash", challengeHash)
				.param("expiresAt", Timestamp.from(expiresAt))
				.param("now", Timestamp.from(now))
				.update();
		return affected == 1;
	}

}
