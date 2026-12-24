package com.yigitucun.warden.credential.infrastructure;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "warden.security.argon2")
public class WardenArgon2Properties {

	public static final long DEFAULT_ACQUIRE_TIMEOUT_MS = 2_000L;

	private Integer maxConcurrency;
	private long acquireTimeoutMs = DEFAULT_ACQUIRE_TIMEOUT_MS;

	public Integer getMaxConcurrency() {
		return this.maxConcurrency;
	}

	public void setMaxConcurrency(Integer maxConcurrency) {
		if (maxConcurrency != null && maxConcurrency <= 0) {
			throw new IllegalArgumentException("warden.security.argon2.max-concurrency must be positive");
		}
		this.maxConcurrency = maxConcurrency;
	}

	public int resolveMaxConcurrency() {
		if (this.maxConcurrency != null) {
			return this.maxConcurrency;
		}
		return Math.max(1, Runtime.getRuntime().availableProcessors());
	}

	public long getAcquireTimeoutMs() {
		return this.acquireTimeoutMs;
	}

	public void setAcquireTimeoutMs(long acquireTimeoutMs) {
		if (acquireTimeoutMs < 0) {
			throw new IllegalArgumentException("warden.security.argon2.acquire-timeout-ms must not be negative");
		}
		this.acquireTimeoutMs = acquireTimeoutMs;
	}

}
