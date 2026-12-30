package com.yigitucun.warden.credential.infrastructure;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import com.yigitucun.warden.credential.application.PasswordHashingOverloadedException;
import com.yigitucun.warden.credential.application.Sha256SecretPasswordEncoder;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class Argon2BulkheadAndSecretEncoderTest {

	@Test
	void bulkheadRecordsAvailablePermitsWaitDurationAndRejectionsInMeterRegistry() throws Exception {
		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		Argon2Bulkhead bulkhead = new Argon2Bulkhead(1, 40, registry);

		Gauge availableGauge = registry.get(Argon2Bulkhead.METRIC_PERMITS_AVAILABLE).gauge();
		Timer waitTimer = registry.get(Argon2Bulkhead.METRIC_WAIT_DURATION).timer();
		Counter rejectedCounter = registry.get(Argon2Bulkhead.METRIC_REJECTED).counter();

		assertThat(availableGauge.value()).isEqualTo(1.0);
		assertThat(waitTimer.count()).isZero();
		assertThat(rejectedCounter.count()).isZero();

		CountDownLatch insideAction = new CountDownLatch(1);
		CountDownLatch releaseAction = new CountDownLatch(1);

		try (ExecutorService executor = Executors.newSingleThreadExecutor()) {
			Future<String> inFlight = executor.submit(() -> bulkhead.execute(() -> {
				insideAction.countDown();
				try {
					releaseAction.await(5, TimeUnit.SECONDS);
				}
				catch (InterruptedException ex) {
					Thread.currentThread().interrupt();
				}
				return "ok";
			}));

			assertThat(insideAction.await(2, TimeUnit.SECONDS)).isTrue();
			assertThat(availableGauge.value()).isZero();

			assertThatThrownBy(() -> bulkhead.execute(() -> "rejected"))
					.isInstanceOf(PasswordHashingOverloadedException.class);
			assertThat(rejectedCounter.count()).isEqualTo(1.0);
			assertThat(waitTimer.count()).isEqualTo(2L);

			releaseAction.countDown();
			assertThat(inFlight.get(2, TimeUnit.SECONDS)).isEqualTo("ok");
			assertThat(availableGauge.value()).isEqualTo(1.0);
		}
	}

	@Test
	void sha256SecretEncoderHashesAndVerifiesInConstantTime() {
		Sha256SecretPasswordEncoder encoder = new Sha256SecretPasswordEncoder();
		String rawSecret = "k9L8m7N6p5Q4r3S2t1U0v9W8x7Y6z5A4b3C2d1E0f9G";

		String hex = encoder.encode(rawSecret);
		String prefixed = Sha256SecretPasswordEncoder.encodePrefixed(rawSecret);

		assertThat(hex).hasSize(64).matches("^[0-9a-f]{64}$");
		assertThat(prefixed).isEqualTo("{sha256}" + hex);

		assertThat(encoder.matches(rawSecret, hex)).isTrue();
		assertThat(encoder.matches(rawSecret, prefixed)).isTrue();
		assertThat(encoder.matches("wrong-secret", hex)).isFalse();
		assertThat(encoder.matches("", hex)).isFalse();
		assertThat(encoder.matches(null, hex)).isFalse();
		assertThat(encoder.matches(rawSecret, null)).isFalse();
		assertThat(encoder.matches(rawSecret, "not-valid-hex")).isFalse();
		assertThat(encoder.matches(rawSecret, "abcd")).isFalse();
	}

	@Test
	void bulkheadRejectsOverflowingCallersWithOverloadedExceptionAndReleasesPermits() throws Exception {
		CountDownLatch insideDelegate = new CountDownLatch(1);
		CountDownLatch releaseDelegate = new CountDownLatch(1);
		PasswordEncoder blockingDelegate = new PasswordEncoder() {
			@Override
			public String encode(CharSequence rawPassword) {
				insideDelegate.countDown();
				try {
					releaseDelegate.await(5, TimeUnit.SECONDS);
				}
				catch (InterruptedException ex) {
					Thread.currentThread().interrupt();
				}
				return "encoded:" + rawPassword;
			}

			@Override
			public boolean matches(CharSequence rawPassword, String encodedPassword) {
				return ("encoded:" + rawPassword).equals(encodedPassword);
			}
		};

		Argon2BulkheadPasswordEncoder bulkhead = new Argon2BulkheadPasswordEncoder(blockingDelegate, 1, 50);

		try (ExecutorService executor = Executors.newSingleThreadExecutor()) {
			Future<String> first = executor.submit(() -> bulkhead.encode("first"));
			assertThat(insideDelegate.await(2, TimeUnit.SECONDS)).isTrue();
			assertThat(bulkhead.availablePermits()).isZero();

			// Second concurrent call times out cleanly with PasswordHashingOverloadedException
			assertThatThrownBy(() -> bulkhead.matches("second", "encoded:second"))
					.isInstanceOf(PasswordHashingOverloadedException.class)
					.satisfies(ex -> assertThat(((PasswordHashingOverloadedException) ex).getRetryAfterSeconds())
							.isGreaterThanOrEqualTo(1L));

			// Release first call -> permit is returned and subsequent call succeeds
			releaseDelegate.countDown();
			assertThat(first.get(2, TimeUnit.SECONDS)).isEqualTo("encoded:first");
			assertThat(bulkhead.availablePermits()).isEqualTo(1);
			assertThat(bulkhead.matches("first", "encoded:first")).isTrue();
		}
	}

	@Test
	void bulkheadReleasesPermitWhenDelegateThrowsAndPropagatesInterruptCleanly() throws Exception {
		PasswordEncoder failingDelegate = new PasswordEncoder() {
			@Override
			public String encode(CharSequence rawPassword) {
				throw new IllegalStateException("boom");
			}

			@Override
			public boolean matches(CharSequence rawPassword, String encodedPassword) {
				return false;
			}
		};

		Argon2BulkheadPasswordEncoder bulkhead = new Argon2BulkheadPasswordEncoder(failingDelegate, 1, 500);
		assertThatThrownBy(() -> bulkhead.encode("pw")).isInstanceOf(IllegalStateException.class);
		assertThat(bulkhead.availablePermits()).isEqualTo(1);

		// Exhaust permit and interrupt a waiting caller
		bulkhead.semaphore().acquire();
		AtomicBoolean interruptedFlagPreserved = new AtomicBoolean(false);
		try {
			Thread waiter = new Thread(() -> {
				try {
					bulkhead.matches("pw", "hash");
				}
				catch (PasswordHashingOverloadedException ex) {
					interruptedFlagPreserved.set(Thread.currentThread().isInterrupted());
				}
			});
			waiter.start();
			Thread.sleep(30);
			waiter.interrupt();
			waiter.join(2_000);
			assertThat(interruptedFlagPreserved.get()).isTrue();
		}
		finally {
			bulkhead.semaphore().release();
		}
	}

	@Test
	void propertiesDefaultToAvailableProcessorsAndRejectInvalidValues() {
		WardenArgon2Properties props = new WardenArgon2Properties();
		assertThat(props.resolveMaxConcurrency()).isEqualTo(Math.max(1, Runtime.getRuntime().availableProcessors()));
		assertThat(props.getAcquireTimeoutMs()).isEqualTo(2_000L);

		props.setMaxConcurrency(4);
		assertThat(props.resolveMaxConcurrency()).isEqualTo(4);

		assertThatThrownBy(() -> props.setMaxConcurrency(0)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> props.setAcquireTimeoutMs(-1)).isInstanceOf(IllegalArgumentException.class);
	}

}
