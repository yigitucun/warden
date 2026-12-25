package com.yigitucun.warden.ratelimit.infrastructure;

import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import com.github.benmanes.caffeine.cache.Ticker;
import com.yigitucun.warden.ratelimit.application.SuspiciousIpSnapshot;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class CaffeineSuspiciousIpTrackerTest {

	@Test
	void distinctUsernamesIncrementOnlyForDifferentNormalizedUsernames() {
		MutableTicker ticker = new MutableTicker();
		CaffeineSuspiciousIpTracker tracker = new CaffeineSuspiciousIpTracker(100, ticker);
		UUID realmId = UUID.randomUUID();

		SuspiciousIpSnapshot s1 = tracker.recordFailure(realmId, "203.0.113.1", "Alice", 60);
		SuspiciousIpSnapshot s2 = tracker.recordFailure(realmId, "203.0.113.1", "  alice  ", 60);
		SuspiciousIpSnapshot s3 = tracker.recordFailure(realmId, "203.0.113.1", "ALICE", 60);
		assertThat(s1).isEqualTo(new SuspiciousIpSnapshot(1, 1));
		assertThat(s2).isEqualTo(new SuspiciousIpSnapshot(2, 1));
		assertThat(s3).isEqualTo(new SuspiciousIpSnapshot(3, 1));

		SuspiciousIpSnapshot s4 = tracker.recordFailure(realmId, "203.0.113.1", "bob", 60);
		SuspiciousIpSnapshot s5 = tracker.recordFailure(realmId, "203.0.113.1", "carol", 60);
		assertThat(s4).isEqualTo(new SuspiciousIpSnapshot(4, 2));
		assertThat(s5).isEqualTo(new SuspiciousIpSnapshot(5, 3));
	}

	@Test
	void slidingWindowExpiryResetsCountsAndRespectsRealmIsolation() {
		MutableTicker ticker = new MutableTicker();
		CaffeineSuspiciousIpTracker tracker = new CaffeineSuspiciousIpTracker(100, ticker);
		UUID realmA = UUID.randomUUID();
		UUID realmB = UUID.randomUUID();

		tracker.recordFailure(realmA, "198.51.100.5", "user1", 60);
		tracker.recordFailure(realmA, "198.51.100.5", "user2", 60);
		assertThat(tracker.countRecentFailures(realmA, "198.51.100.5", "user1", 60)).isEqualTo(2);
		assertThat(tracker.countRecentFailures(realmB, "198.51.100.5", "user1", 60)).isZero();

		ticker.advance(Duration.ofSeconds(61));
		assertThat(tracker.countRecentFailures(realmA, "198.51.100.5", "user1", 60)).isZero();

		SuspiciousIpSnapshot afterExpiry = tracker.recordFailure(realmA, "198.51.100.5", "user3", 60);
		assertThat(afterExpiry).isEqualTo(new SuspiciousIpSnapshot(1, 1));
	}

	@Test
	void cacheEnforcesMaximumSizeBound() {
		MutableTicker ticker = new MutableTicker();
		CaffeineSuspiciousIpTracker tracker = new CaffeineSuspiciousIpTracker(5, ticker);
		UUID realmId = UUID.randomUUID();

		for (int i = 0; i < 50; i++) {
			tracker.recordFailure(realmId, "192.0.2." + i, "user-" + i, 600);
		}
		assertThat(tracker.estimatedIpEntryCount()).isLessThanOrEqualTo(5);
	}

	private static final class MutableTicker implements Ticker {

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
