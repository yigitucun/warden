package com.yigitucun.warden.oauth2.infrastructure;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Bounded in-memory replay protection cache for RFC 7523 {@code private_key_jwt}
 * client assertion {@code jti} claims (single-node, zero Redis).
 */
@Component
public class WardenJwtAssertionReplayCache {

	private static final long MAX_ENTRIES = 50_000;
	private static final Duration CACHE_RETENTION = Duration.ofMinutes(15);

	private final Cache<ReplayKey, Instant> seenJtis = Caffeine.newBuilder()
			.maximumSize(MAX_ENTRIES)
			.expireAfterWrite(CACHE_RETENTION)
			.build();
	private final Clock clock;

	@Autowired
	public WardenJwtAssertionReplayCache() {
		this(Clock.systemUTC());
	}

	public WardenJwtAssertionReplayCache(Clock clock) {
		this.clock = clock;
	}

	/**
	 * Marks a {@code (realmId, clientId, jti)} tuple as used.
	 *
	 * @return {@code true} if the {@code jti} had not been used (or its prior entry expired),
	 *         {@code false} if it is a replay.
	 */
	public boolean markIfUnused(UUID realmId, String clientId, String jti, Instant expiresAt) {
		if (realmId == null || clientId == null || jti == null || jti.isBlank()) {
			return true;
		}
		Instant now = Instant.now(this.clock);
		Instant entryExpiry = (expiresAt != null && expiresAt.isAfter(now))
				? expiresAt
				: now.plus(Duration.ofMinutes(5));
		ReplayKey key = new ReplayKey(realmId, clientId, jti);

		Instant existing = this.seenJtis.asMap().putIfAbsent(key, entryExpiry);
		if (existing == null) {
			return true;
		}
		if (!existing.isAfter(now)) {
			return this.seenJtis.asMap().replace(key, existing, entryExpiry);
		}
		return false;
	}

	public void clear() {
		this.seenJtis.invalidateAll();
	}

	private record ReplayKey(UUID realmId, String clientId, String jti) {
	}

}
