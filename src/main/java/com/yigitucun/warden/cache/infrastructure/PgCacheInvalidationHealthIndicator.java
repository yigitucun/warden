package com.yigitucun.warden.cache.infrastructure;

import java.time.Instant;
import java.util.Objects;

import org.jspecify.annotations.Nullable;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;

/**
 * Actuator {@link HealthIndicator} reporting the connectivity state of the dedicated
 * PostgreSQL {@code LISTEN/NOTIFY} cache invalidation listener.
 *
 * <p>Included in the aggregate {@code /actuator/health} endpoint and intentionally excluded
 * from Kubernetes {@code /actuator/health/liveness} and {@code /actuator/health/readiness}
 * probe groups so transient notification reconnects never trigger pod restarts or traffic
 * eviction.
 */
public class PgCacheInvalidationHealthIndicator implements HealthIndicator {

	private final PgCacheInvalidationListener listener;

	public PgCacheInvalidationHealthIndicator(PgCacheInvalidationListener listener) {
		this.listener = Objects.requireNonNull(listener, "listener must not be null");
	}

	@Override
	public Health health() {
		boolean enabled = this.listener.isEnabled();
		boolean connected = this.listener.isConnected();
		long reconnectCount = this.listener.getReconnectCount();
		String lastConnectedAt = formatLastConnectedAt(this.listener.getLastConnectedAt());

		if (!enabled) {
			return Health.up()
					.withDetail("enabled", false)
					.withDetail("connected", false)
					.withDetail("reconnectCount", reconnectCount)
					.withDetail("lastConnectedAt", lastConnectedAt)
					.build();
		}

		Health.Builder builder = connected ? Health.up() : Health.down();
		return builder
				.withDetail("connected", connected)
				.withDetail("reconnectCount", reconnectCount)
				.withDetail("lastConnectedAt", lastConnectedAt)
				.build();
	}

	private static String formatLastConnectedAt(@Nullable Instant lastConnectedAt) {
		return lastConnectedAt != null ? lastConnectedAt.toString() : "none";
	}

}
