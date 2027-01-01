package com.yigitucun.warden.ratelimit.infrastructure;

import java.util.Map;
import java.util.Objects;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Ticker;
import com.yigitucun.warden.ratelimit.application.RateLimitResult;
import com.yigitucun.warden.ratelimit.application.RateLimiter;

/**
 * In-memory, per-node Caffeine rate limiter with separate bounded caches per bucket.
 *
 * <p>{@code warden.rate-limit.max-entries} is applied independently to each bucket
 * ({@link #BUCKET_AUTH} and {@link #BUCKET_TOKEN}), so the total in-memory entry budget
 * across both buckets is {@code 2 * max-entries}. Because counters are node-local,
 * multi-replica deployments should also enforce rate limiting at the reverse proxy or
 * ingress layer.
 */
public class CaffeineRateLimiter implements RateLimiter {

	private static final long NANOS_PER_SECOND = 1_000_000_000L;
	private static final String UNKNOWN_IP = "unknown";

	private final boolean enabled;
	private final Map<String, BucketState> buckets;
	private final Ticker ticker;

	public CaffeineRateLimiter(WardenRateLimitProperties properties) {
		this(properties, Ticker.systemTicker());
	}

	public CaffeineRateLimiter(WardenRateLimitProperties properties, Ticker ticker) {
		Objects.requireNonNull(properties, "WardenRateLimitProperties must not be null");
		this.enabled = properties.isEnabled();
		this.ticker = Objects.requireNonNull(ticker, "Ticker must not be null");
		// Applied per bucket (auth + token + admin_api => worst-case total budget = 3 * maxEntries).
		long maxEntriesPerBucket = properties.getMaxEntries();
		this.buckets = Map.of(
				BUCKET_AUTH, createBucketState(properties.getAuth(), maxEntriesPerBucket, this.ticker),
				BUCKET_TOKEN, createBucketState(properties.getToken(), maxEntriesPerBucket, this.ticker),
				BUCKET_ADMIN_API, createBucketState(properties.getAdminApi(), maxEntriesPerBucket, this.ticker)
		);
	}

	@Override
	public RateLimitResult tryAcquire(String bucketName, String clientIp) {
		if (bucketName == null || bucketName.isBlank()) {
			throw new IllegalArgumentException("Bucket name must not be blank");
		}
		BucketState bucket = this.buckets.get(bucketName);
		if (bucket == null) {
			throw new IllegalArgumentException("Unknown rate limit bucket: " + bucketName);
		}

		String normalizedIp = (clientIp == null || clientIp.isBlank()) ? UNKNOWN_IP : clientIp.trim();
		RateLimitKey key = new RateLimitKey(bucketName, normalizedIp);
		long now = this.ticker.read();

		WindowCounter existing = bucket.cache().getIfPresent(key);
		if (existing != null && (existing.resetAtNanos() - now) > 0 && existing.count() > bucket.capacity()) {
			long retryAfter = computeRetryAfterSeconds(existing.resetAtNanos() - now);
			return RateLimitResult.rejected(retryAfter, bucket.capacity(), false);
		}

		WindowCounter updated = bucket.cache().asMap().compute(key, (k, current) -> {
			if (current == null || (current.resetAtNanos() - now) <= 0) {
				return new WindowCounter(now + bucket.windowNanos(), 1L);
			}
			long nextCount = current.count() <= bucket.capacity() + 1
					? current.count() + 1
					: current.count();
			return new WindowCounter(current.resetAtNanos(), nextCount);
		});

		if (updated.count() <= bucket.capacity()) {
			long remaining = bucket.capacity() - updated.count();
			return RateLimitResult.allowed(remaining, bucket.capacity());
		}

		long retryAfter = computeRetryAfterSeconds(updated.resetAtNanos() - now);
		boolean firstRejection = updated.count() == bucket.capacity() + 1;
		return RateLimitResult.rejected(retryAfter, bucket.capacity(), firstRejection);
	}

	@Override
	public boolean isEnabled() {
		return this.enabled;
	}

	@Override
	public void clear() {
		for (BucketState bucket : this.buckets.values()) {
			bucket.cache().invalidateAll();
		}
	}

	private static BucketState createBucketState(
			WardenRateLimitProperties.Bucket config,
			long maxEntries,
			Ticker ticker
	) {
		long windowNanos = Math.max(1L, config.getWindow().toNanos());
		Cache<RateLimitKey, WindowCounter> cache = Caffeine.newBuilder()
				.maximumSize(maxEntries)
				.expireAfterWrite(config.getWindow())
				.ticker(ticker)
				.build();
		return new BucketState(config.getCapacity(), windowNanos, cache);
	}

	private static long computeRetryAfterSeconds(long remainingNanos) {
		if (remainingNanos <= 0) {
			return 1L;
		}
		long seconds = (remainingNanos + NANOS_PER_SECOND - 1L) / NANOS_PER_SECOND;
		return Math.max(1L, seconds);
	}

	record RateLimitKey(String bucketName, String clientIp) {
	}

	record WindowCounter(long resetAtNanos, long count) {
	}

	private record BucketState(
			long capacity,
			long windowNanos,
			Cache<RateLimitKey, WindowCounter> cache
	) {
	}

}
