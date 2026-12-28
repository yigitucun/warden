package com.yigitucun.warden.ratelimit.infrastructure;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "warden.rate-limit")
public class WardenRateLimitProperties {

	public static final long DEFAULT_MAX_ENTRIES = 100_000L;
	public static final long DEFAULT_SUSPICIOUS_IP_MAX_ENTRIES = 50_000L;
	public static final long DEFAULT_AUTH_CAPACITY = 10L;
	public static final long DEFAULT_TOKEN_CAPACITY = 60L;
	public static final long DEFAULT_ADMIN_API_CAPACITY = 120L;
	public static final Duration DEFAULT_WINDOW = Duration.ofSeconds(60);

	private boolean enabled = true;
	/**
	 * Maximum tracked IP entries per bucket ({@code auth}, {@code token}, and {@code admin_api} each
	 * have their own bounded cache, so the total worst-case memory budget is {@code 3 * maxEntries}).
	 */
	private long maxEntries = DEFAULT_MAX_ENTRIES;
	private long suspiciousIpMaxEntries = DEFAULT_SUSPICIOUS_IP_MAX_ENTRIES;
	private final Bucket auth = new Bucket(DEFAULT_AUTH_CAPACITY, DEFAULT_WINDOW);
	private final Bucket token = new Bucket(DEFAULT_TOKEN_CAPACITY, DEFAULT_WINDOW);
	private final Bucket adminApi = new Bucket(DEFAULT_ADMIN_API_CAPACITY, DEFAULT_WINDOW);

	public boolean isEnabled() {
		return this.enabled;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	public long getMaxEntries() {
		return this.maxEntries;
	}

	public void setMaxEntries(long maxEntries) {
		if (maxEntries <= 0) {
			throw new IllegalArgumentException("warden.rate-limit.max-entries must be positive");
		}
		this.maxEntries = maxEntries;
	}

	public long getSuspiciousIpMaxEntries() {
		return this.suspiciousIpMaxEntries;
	}

	public void setSuspiciousIpMaxEntries(long suspiciousIpMaxEntries) {
		if (suspiciousIpMaxEntries <= 0) {
			throw new IllegalArgumentException("warden.rate-limit.suspicious-ip-max-entries must be positive");
		}
		this.suspiciousIpMaxEntries = suspiciousIpMaxEntries;
	}

	public Bucket getAuth() {
		return this.auth;
	}

	public Bucket getToken() {
		return this.token;
	}

	public Bucket getAdminApi() {
		return this.adminApi;
	}

	public static final class Bucket {

		private long capacity;
		private Duration window;

		public Bucket() {
			this(DEFAULT_AUTH_CAPACITY, DEFAULT_WINDOW);
		}

		public Bucket(long capacity, Duration window) {
			setCapacity(capacity);
			setWindow(window);
		}

		public long getCapacity() {
			return this.capacity;
		}

		public void setCapacity(long capacity) {
			if (capacity <= 0) {
				throw new IllegalArgumentException("Rate limit bucket capacity must be positive");
			}
			this.capacity = capacity;
		}

		public Duration getWindow() {
			return this.window;
		}

		public void setWindow(Duration window) {
			if (window == null || window.isZero() || window.isNegative()) {
				throw new IllegalArgumentException("Rate limit bucket window must be positive");
			}
			this.window = window;
		}

	}

}
