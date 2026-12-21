package com.yigitucun.warden.ratelimit.infrastructure;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicLong;

import com.github.benmanes.caffeine.cache.Ticker;
import com.yigitucun.warden.ratelimit.application.RateLimitResult;
import com.yigitucun.warden.ratelimit.application.RateLimiter;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CaffeineRateLimiterTest {

	@Test
	void allowsRequestsUnderLimitAndBlocksOnceCapacityIsExceeded() {
		FakeTicker ticker = new FakeTicker();
		WardenRateLimitProperties properties = createProperties(3, Duration.ofSeconds(60), 5, Duration.ofSeconds(60));
		CaffeineRateLimiter limiter = new CaffeineRateLimiter(properties, ticker);

		RateLimitResult first = limiter.tryAcquire(RateLimiter.BUCKET_AUTH, "203.0.113.10");
		assertThat(first.allowed()).isTrue();
		assertThat(first.remaining()).isEqualTo(2);
		assertThat(first.retryAfterSeconds()).isZero();
		assertThat(first.limit()).isEqualTo(3);
		assertThat(first.firstRejection()).isFalse();

		RateLimitResult second = limiter.tryAcquire(RateLimiter.BUCKET_AUTH, "203.0.113.10");
		assertThat(second.allowed()).isTrue();
		assertThat(second.remaining()).isEqualTo(1);

		RateLimitResult third = limiter.tryAcquire(RateLimiter.BUCKET_AUTH, "203.0.113.10");
		assertThat(third.allowed()).isTrue();
		assertThat(third.remaining()).isZero();

		RateLimitResult fourth = limiter.tryAcquire(RateLimiter.BUCKET_AUTH, "203.0.113.10");
		assertThat(fourth.allowed()).isFalse();
		assertThat(fourth.remaining()).isZero();
		assertThat(fourth.limit()).isEqualTo(3);
		assertThat(fourth.retryAfterSeconds()).isEqualTo(60);
		assertThat(fourth.firstRejection()).isTrue();

		RateLimitResult fifth = limiter.tryAcquire(RateLimiter.BUCKET_AUTH, "203.0.113.10");
		assertThat(fifth.allowed()).isFalse();
		assertThat(fifth.firstRejection()).isFalse();
	}

	@Test
	void calculatesRetryAfterWithCeilingRoundingAndResetsAfterWindowExpires() {
		FakeTicker ticker = new FakeTicker();
		WardenRateLimitProperties properties = createProperties(2, Duration.ofSeconds(60), 10, Duration.ofSeconds(60));
		CaffeineRateLimiter limiter = new CaffeineRateLimiter(properties, ticker);

		assertThat(limiter.tryAcquire(RateLimiter.BUCKET_AUTH, "203.0.113.20").allowed()).isTrue();
		ticker.advance(Duration.ofSeconds(10));
		assertThat(limiter.tryAcquire(RateLimiter.BUCKET_AUTH, "203.0.113.20").allowed()).isTrue();

		// At t = 25.2s, remaining time in the 60s window is 34.8s -> ceil = 35s
		ticker.advance(Duration.ofMillis(15_200));
		RateLimitResult blockedAt25s = limiter.tryAcquire(RateLimiter.BUCKET_AUTH, "203.0.113.20");
		assertThat(blockedAt25s.allowed()).isFalse();
		assertThat(blockedAt25s.retryAfterSeconds()).isEqualTo(35);
		assertThat(blockedAt25s.firstRejection()).isTrue();

		// At t = 59.95s, remaining time is 50ms -> minimum Retry-After is 1s
		ticker.advance(Duration.ofMillis(34_750));
		RateLimitResult blockedNearEnd = limiter.tryAcquire(RateLimiter.BUCKET_AUTH, "203.0.113.20");
		assertThat(blockedNearEnd.allowed()).isFalse();
		assertThat(blockedNearEnd.retryAfterSeconds()).isEqualTo(1);
		assertThat(blockedNearEnd.firstRejection()).isFalse();

		// At t = 60.0s, window resets and allows requests again
		ticker.advance(Duration.ofMillis(50));
		RateLimitResult afterReset = limiter.tryAcquire(RateLimiter.BUCKET_AUTH, "203.0.113.20");
		assertThat(afterReset.allowed()).isTrue();
		assertThat(afterReset.remaining()).isEqualTo(1);

		// Exhausting the new window flags firstRejection = true again for the new window
		assertThat(limiter.tryAcquire(RateLimiter.BUCKET_AUTH, "203.0.113.20").allowed()).isTrue();
		RateLimitResult firstBlockedInNewWindow = limiter.tryAcquire(RateLimiter.BUCKET_AUTH, "203.0.113.20");
		assertThat(firstBlockedInNewWindow.allowed()).isFalse();
		assertThat(firstBlockedInNewWindow.firstRejection()).isTrue();
	}

	@Test
	void isolatesBucketsAndClientIpsIndependently() {
		FakeTicker ticker = new FakeTicker();
		WardenRateLimitProperties properties = createProperties(1, Duration.ofSeconds(60), 2, Duration.ofSeconds(60));
		CaffeineRateLimiter limiter = new CaffeineRateLimiter(properties, ticker);

		assertThat(limiter.tryAcquire(RateLimiter.BUCKET_AUTH, "198.51.100.1").allowed()).isTrue();
		assertThat(limiter.tryAcquire(RateLimiter.BUCKET_AUTH, "198.51.100.1").allowed()).isFalse();

		// Same IP on 'token' bucket is still allowed
		assertThat(limiter.tryAcquire(RateLimiter.BUCKET_TOKEN, "198.51.100.1").allowed()).isTrue();
		assertThat(limiter.tryAcquire(RateLimiter.BUCKET_TOKEN, "198.51.100.1").allowed()).isTrue();
		assertThat(limiter.tryAcquire(RateLimiter.BUCKET_TOKEN, "198.51.100.1").allowed()).isFalse();

		// Different IP on 'auth' bucket is unaffected
		assertThat(limiter.tryAcquire(RateLimiter.BUCKET_AUTH, "198.51.100.2").allowed()).isTrue();
	}

	@Test
	void concurrentBurstMarksExactlyOneFirstRejectionInWindow() throws Exception {
		FakeTicker ticker = new FakeTicker();
		WardenRateLimitProperties properties = createProperties(5, Duration.ofSeconds(60), 60, Duration.ofSeconds(60));
		CaffeineRateLimiter limiter = new CaffeineRateLimiter(properties, ticker);

		int totalRequests = 40;
		CountDownLatch startGate = new CountDownLatch(1);
		List<Future<RateLimitResult>> futures = new ArrayList<>(totalRequests);

		try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
			for (int i = 0; i < totalRequests; i++) {
				Callable<RateLimitResult> task = () -> {
					startGate.await();
					return limiter.tryAcquire(RateLimiter.BUCKET_AUTH, "203.0.113.99");
				};
				futures.add(executor.submit(task));
			}
			startGate.countDown();

			long allowedCount = 0;
			long firstRejectionCount = 0;
			for (Future<RateLimitResult> future : futures) {
				RateLimitResult result = future.get();
				if (result.allowed()) {
					allowedCount++;
				}
				else if (result.firstRejection()) {
					firstRejectionCount++;
				}
			}

			assertThat(allowedCount).isEqualTo(5);
			assertThat(firstRejectionCount).isEqualTo(1);
		}
	}

	@Test
	void rejectsUnknownBucketsAndInvalidConfigurationBounds() {
		WardenRateLimitProperties properties = new WardenRateLimitProperties();
		CaffeineRateLimiter limiter = new CaffeineRateLimiter(properties);

		assertThatThrownBy(() -> limiter.tryAcquire("unknown", "127.0.0.1"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> properties.setMaxEntries(0))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> properties.getAuth().setCapacity(0))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> properties.getToken().setWindow(Duration.ZERO))
				.isInstanceOf(IllegalArgumentException.class);
	}

	private static WardenRateLimitProperties createProperties(
			long authCapacity,
			Duration authWindow,
			long tokenCapacity,
			Duration tokenWindow
	) {
		WardenRateLimitProperties properties = new WardenRateLimitProperties();
		properties.getAuth().setCapacity(authCapacity);
		properties.getAuth().setWindow(authWindow);
		properties.getToken().setCapacity(tokenCapacity);
		properties.getToken().setWindow(tokenWindow);
		return properties;
	}

	private static final class FakeTicker implements Ticker {

		private final AtomicLong nanos = new AtomicLong(1_000_000_000L);

		@Override
		public long read() {
			return this.nanos.get();
		}

		void advance(Duration duration) {
			this.nanos.addAndGet(duration.toNanos());
		}

	}

}
