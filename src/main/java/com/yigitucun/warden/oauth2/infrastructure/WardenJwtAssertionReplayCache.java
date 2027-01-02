package com.yigitucun.warden.oauth2.infrastructure;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Objects;
import java.util.UUID;

import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * Multi-node PostgreSQL-backed replay protection for RFC 7523 {@code private_key_jwt}
 * client assertion {@code jti} claims (zero Redis).
 *
 * <p>Stores only deterministic SHA-256 hex digests of {@code jti} scoped by
 * {@code (realm_id, client_id, jti_hash)} so unbounded {@code jti} strings never bloat
 * indexes and raw {@code jti} values are never persisted or logged.
 */
@Component
public class WardenJwtAssertionReplayCache {

	static final Duration DEFAULT_TTL = Duration.ofMinutes(5);
	static final Duration MAX_TTL = Duration.ofMinutes(15);

	private final JdbcClient jdbcClient;
	private final Clock clock;

	@Autowired
	public WardenJwtAssertionReplayCache(JdbcClient jdbcClient) {
		this(jdbcClient, Clock.systemUTC());
	}

	public WardenJwtAssertionReplayCache(JdbcClient jdbcClient, Clock clock) {
		this.jdbcClient = Objects.requireNonNull(jdbcClient, "jdbcClient must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
	}

	/**
	 * Atomically marks a {@code (realmId, clientId, jti)} tuple as used in PostgreSQL.
	 *
	 * <p>Uses {@code INSERT ... ON CONFLICT DO UPDATE ... WHERE expires_at <= :now} so active
	 * replays across concurrent threads or separate nodes affect 0 rows and are rejected
	 * immediately, while expired entries awaiting retention purge can be cleanly overwritten.
	 *
	 * @return {@code true} if the {@code jti} had not been used (or its prior entry expired),
	 *         {@code false} if it is an active replay.
	 */
	public boolean markIfUnused(UUID realmId, String clientId, @Nullable String jti, @Nullable Instant expiresAt) {
		if (realmId == null) {
			throw new IllegalArgumentException("realmId must not be null");
		}
		if (clientId == null || clientId.isBlank()) {
			throw new IllegalArgumentException("clientId must not be blank");
		}
		if (jti == null || jti.isBlank()) {
			return false;
		}
		Instant now = Instant.now(this.clock);
		Instant entryExpiry = resolveExpiry(now, expiresAt);
		String jtiHash = sha256Hex(jti);

		int affected = this.jdbcClient.sql("""
				INSERT INTO oauth2_client_assertion_jtis (
					realm_id, client_id, jti_hash, expires_at, created_at
				)
				VALUES (:realmId, :clientId, :jtiHash, :expiresAt, :now)
				ON CONFLICT (realm_id, client_id, jti_hash)
				DO UPDATE SET
					expires_at = EXCLUDED.expires_at,
					created_at = EXCLUDED.created_at
				WHERE oauth2_client_assertion_jtis.expires_at <= :now
				""")
				.param("realmId", realmId)
				.param("clientId", clientId)
				.param("jtiHash", jtiHash)
				.param("expiresAt", Timestamp.from(entryExpiry))
				.param("now", Timestamp.from(now))
				.update();
		return affected == 1;
	}

	static Instant resolveExpiry(Instant now, @Nullable Instant expiresAt) {
		if (expiresAt == null || !expiresAt.isAfter(now)) {
			return now.plus(DEFAULT_TTL);
		}
		Instant maxExpiry = now.plus(MAX_TTL);
		return expiresAt.isAfter(maxExpiry) ? maxExpiry : expiresAt;
	}

	static String sha256Hex(String value) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			return HexFormat.of().formatHex(digest.digest(value.getBytes(StandardCharsets.UTF_8)));
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-256 algorithm not available", ex);
		}
	}

}
