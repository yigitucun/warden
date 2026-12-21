package com.yigitucun.warden.ratelimit.application;

public record RateLimitResult(
		boolean allowed,
		long remaining,
		long retryAfterSeconds,
		long limit,
		boolean firstRejection
) {

	public RateLimitResult {
		if (limit <= 0) {
			throw new IllegalArgumentException("Rate limit must be positive");
		}
		if (remaining < 0) {
			throw new IllegalArgumentException("Remaining requests must not be negative");
		}
		if (retryAfterSeconds < 0) {
			throw new IllegalArgumentException("Retry-After seconds must not be negative");
		}
	}

	public static RateLimitResult allowed(long remaining, long limit) {
		return new RateLimitResult(true, Math.max(0L, remaining), 0L, limit, false);
	}

	public static RateLimitResult rejected(long retryAfterSeconds, long limit, boolean firstRejection) {
		return new RateLimitResult(false, 0L, Math.max(1L, retryAfterSeconds), limit, firstRejection);
	}

}
