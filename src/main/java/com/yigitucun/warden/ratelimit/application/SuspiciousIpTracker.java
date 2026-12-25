package com.yigitucun.warden.ratelimit.application;

import java.util.UUID;

/**
 * Sliding-window tracker for failed authentication attempts per {@code (realmId, clientIp)}
 * and per {@code (realmId, usernameHash)}.
 *
 * <p>Designed as a clean abstraction so alternative distributed backends (e.g. Redis) can
 * replace the default bounded Caffeine implementation without modifying callers.
 */
public interface SuspiciousIpTracker {

	SuspiciousIpSnapshot recordFailure(UUID realmId, String clientIp, String username, int windowSeconds);

	int countRecentFailures(UUID realmId, String clientIp, String username, int windowSeconds);

	void clear(UUID realmId, String clientIp);

	void clearAll();

}
