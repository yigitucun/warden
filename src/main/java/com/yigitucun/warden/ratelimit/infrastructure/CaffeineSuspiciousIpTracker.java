package com.yigitucun.warden.ratelimit.infrastructure;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Ticker;
import com.yigitucun.warden.ratelimit.application.SuspiciousIpSnapshot;
import com.yigitucun.warden.ratelimit.application.SuspiciousIpTracker;
import com.yigitucun.warden.user.application.UserIdentifierNormalizer;

/**
 * Bounded, node-local Caffeine implementation of {@link SuspiciousIpTracker}.
 *
 * <p>Raw usernames are never retained in memory; they are normalized (trimmed and lowercased)
 * and SHA-256 hashed to a truncated 32-character hex key. Per-IP timestamp deques and distinct
 * username maps are strictly capped to prevent memory exhaustion under distributed stuffing.
 */
public class CaffeineSuspiciousIpTracker implements SuspiciousIpTracker {

	static final int MAX_TIMESTAMPS_PER_KEY = 10_000;
	static final int MAX_DISTINCT_USERNAMES_PER_IP = 1_024;
	private static final int USERNAME_HASH_BYTES = 16; // 32 hex chars
	private static final Duration CACHE_EXPIRE_AFTER_ACCESS = Duration.ofHours(24);
	private static final long NANOS_PER_SECOND = 1_000_000_000L;

	private final Cache<IpKey, IpFailureWindow> ipCache;
	private final Cache<UserKey, UserFailureWindow> userCache;
	private final Ticker ticker;

	public CaffeineSuspiciousIpTracker(long maxEntries) {
		this(maxEntries, Ticker.systemTicker());
	}

	public CaffeineSuspiciousIpTracker(long maxEntries, Ticker ticker) {
		if (maxEntries <= 0) {
			throw new IllegalArgumentException("maxEntries must be positive");
		}
		this.ticker = Objects.requireNonNull(ticker, "Ticker must not be null");
		this.ipCache = Caffeine.newBuilder()
				.maximumSize(maxEntries)
				.expireAfterAccess(CACHE_EXPIRE_AFTER_ACCESS)
				.ticker(this.ticker)
				.build();
		this.userCache = Caffeine.newBuilder()
				.maximumSize(maxEntries)
				.expireAfterAccess(CACHE_EXPIRE_AFTER_ACCESS)
				.ticker(this.ticker)
				.build();
	}

	@Override
	public SuspiciousIpSnapshot recordFailure(UUID realmId, String clientIp, String username, int windowSeconds) {
		if (realmId == null) {
			return SuspiciousIpSnapshot.EMPTY;
		}
		long windowNanos = Math.max(1L, windowSeconds) * NANOS_PER_SECOND;
		long now = this.ticker.read();
		long cutoff = now - windowNanos;
		String usernameHash = hashUsername(username);

		if (usernameHash != null) {
			UserKey userKey = new UserKey(realmId, usernameHash);
			UserFailureWindow userWindow = this.userCache.get(userKey, k -> new UserFailureWindow());
			if (userWindow != null) {
				userWindow.record(now, cutoff);
			}
		}

		String normalizedIp = normalizeIp(clientIp);
		if (normalizedIp == null) {
			return SuspiciousIpSnapshot.EMPTY;
		}
		IpKey ipKey = new IpKey(realmId, normalizedIp);
		IpFailureWindow window = this.ipCache.get(ipKey, k -> new IpFailureWindow());
		if (window == null) {
			return SuspiciousIpSnapshot.EMPTY;
		}
		return window.record(now, cutoff, usernameHash);
	}

	@Override
	public int countRecentFailures(UUID realmId, String clientIp, String username, int windowSeconds) {
		if (realmId == null) {
			return 0;
		}
		long windowNanos = Math.max(1L, windowSeconds) * NANOS_PER_SECOND;
		long cutoff = this.ticker.read() - windowNanos;

		int ipFailures = 0;
		String normalizedIp = normalizeIp(clientIp);
		if (normalizedIp != null) {
			IpFailureWindow ipWindow = this.ipCache.getIfPresent(new IpKey(realmId, normalizedIp));
			if (ipWindow != null) {
				ipFailures = ipWindow.countSince(cutoff);
			}
		}

		int userFailures = 0;
		String usernameHash = hashUsername(username);
		if (usernameHash != null) {
			UserFailureWindow userWindow = this.userCache.getIfPresent(new UserKey(realmId, usernameHash));
			if (userWindow != null) {
				userFailures = userWindow.countSince(cutoff);
			}
		}

		return Math.max(ipFailures, userFailures);
	}

	@Override
	public void clear(UUID realmId, String clientIp) {
		String normalizedIp = normalizeIp(clientIp);
		if (realmId == null || normalizedIp == null) {
			return;
		}
		this.ipCache.invalidate(new IpKey(realmId, normalizedIp));
	}

	@Override
	public void clearAll() {
		this.ipCache.invalidateAll();
		this.userCache.invalidateAll();
	}

	public long estimatedIpEntryCount() {
		this.ipCache.cleanUp();
		return this.ipCache.estimatedSize();
	}

	static String hashUsername(String username) {
		String normalized = UserIdentifierNormalizer.normalizeUsernameLowercase(username);
		if (normalized == null) {
			return null;
		}
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			byte[] hash = digest.digest(normalized.getBytes(StandardCharsets.UTF_8));
			return HexFormat.of().formatHex(hash, 0, USERNAME_HASH_BYTES);
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-256 algorithm unavailable", ex);
		}
	}

	private static String normalizeIp(String clientIp) {
		if (clientIp == null) {
			return null;
		}
		String trimmed = clientIp.trim();
		return trimmed.isEmpty() ? null : trimmed;
	}

	private record IpKey(UUID realmId, String clientIp) {
	}

	private record UserKey(UUID realmId, String usernameHash) {
	}

	private static final class UserFailureWindow {

		private final Deque<Long> timestamps = new ArrayDeque<>();

		synchronized void record(long now, long cutoff) {
			pruneOlderThan(this.timestamps, cutoff);
			if (this.timestamps.size() >= MAX_TIMESTAMPS_PER_KEY) {
				this.timestamps.pollFirst();
			}
			this.timestamps.addLast(now);
		}

		synchronized int countSince(long cutoff) {
			pruneOlderThan(this.timestamps, cutoff);
			return this.timestamps.size();
		}

	}

	private static final class IpFailureWindow {

		private final Deque<Long> timestamps = new ArrayDeque<>();
		private final LinkedHashMap<String, Long> usernameLastSeen = new LinkedHashMap<>(16, 0.75f, true);

		synchronized SuspiciousIpSnapshot record(long now, long cutoff, String usernameHash) {
			pruneOlderThan(this.timestamps, cutoff);
			pruneUsernamesOlderThan(cutoff);

			if (this.timestamps.size() >= MAX_TIMESTAMPS_PER_KEY) {
				this.timestamps.pollFirst();
			}
			this.timestamps.addLast(now);

			if (usernameHash != null) {
				this.usernameLastSeen.put(usernameHash, now);
				while (this.usernameLastSeen.size() > MAX_DISTINCT_USERNAMES_PER_IP) {
					Iterator<String> it = this.usernameLastSeen.keySet().iterator();
					if (it.hasNext()) {
						it.next();
						it.remove();
					}
					else {
						break;
					}
				}
			}
			return new SuspiciousIpSnapshot(this.timestamps.size(), this.usernameLastSeen.size());
		}

		synchronized int countSince(long cutoff) {
			pruneOlderThan(this.timestamps, cutoff);
			pruneUsernamesOlderThan(cutoff);
			return this.timestamps.size();
		}

		private void pruneUsernamesOlderThan(long cutoff) {
			// accessOrder=true keeps entries sorted oldest-to-newest by lastSeenNanos.
			Iterator<Map.Entry<String, Long>> it = this.usernameLastSeen.entrySet().iterator();
			while (it.hasNext()) {
				Map.Entry<String, Long> entry = it.next();
				if (entry.getValue() - cutoff < 0) {
					it.remove();
				}
				else {
					break;
				}
			}
		}

	}

	private static void pruneOlderThan(Deque<Long> deque, long cutoff) {
		while (!deque.isEmpty() && (deque.peekFirst() - cutoff) < 0) {
			deque.pollFirst();
		}
	}

}
