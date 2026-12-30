package com.yigitucun.warden.credential.infrastructure;

import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

import com.yigitucun.warden.credential.application.PasswordHashingOverloadedException;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.jspecify.annotations.Nullable;

/**
 * Bounded semaphore bulkhead protecting CPU/memory-intensive Argon2 operations.
 * Kept separate from {@link org.springframework.security.crypto.password.PasswordEncoder}
 * so the Spring ApplicationContext registers a single {@code PasswordEncoder} bean for
 * Spring Security and Spring Authorization Server auto-detection.
 */
public class Argon2Bulkhead {

	public static final String METRIC_PERMITS_AVAILABLE = "warden.argon2.permits.available";
	public static final String METRIC_WAIT_DURATION = "warden.argon2.wait.duration";
	public static final String METRIC_REJECTED = "warden.argon2.rejected";

	private final int maxConcurrency;
	private final long acquireTimeoutMs;
	private final long retryAfterSeconds;
	private final Semaphore semaphore;
	private final @Nullable Timer waitDurationTimer;
	private final @Nullable Counter rejectedCounter;

	public Argon2Bulkhead(int maxConcurrency, long acquireTimeoutMs) {
		this(maxConcurrency, acquireTimeoutMs, null);
	}

	public Argon2Bulkhead(int maxConcurrency, long acquireTimeoutMs, @Nullable MeterRegistry meterRegistry) {
		if (maxConcurrency <= 0) {
			throw new IllegalArgumentException("Argon2 max concurrency must be positive");
		}
		if (acquireTimeoutMs < 0) {
			throw new IllegalArgumentException("Argon2 acquire timeout must not be negative");
		}
		this.maxConcurrency = maxConcurrency;
		this.acquireTimeoutMs = acquireTimeoutMs;
		this.retryAfterSeconds = Math.max(1L, (acquireTimeoutMs + 999L) / 1000L);
		this.semaphore = new Semaphore(maxConcurrency, true);
		if (meterRegistry != null) {
			Gauge.builder(METRIC_PERMITS_AVAILABLE, this.semaphore, Semaphore::availablePermits)
					.description("Current available permits in the Argon2 password hashing bulkhead")
					.register(meterRegistry);
			this.waitDurationTimer = Timer.builder(METRIC_WAIT_DURATION)
					.description("Time spent waiting to acquire an Argon2 password hashing permit")
					.register(meterRegistry);
			this.rejectedCounter = Counter.builder(METRIC_REJECTED)
					.description("Total Argon2 password hashing requests rejected due to bulkhead saturation or interruption")
					.register(meterRegistry);
		}
		else {
			this.waitDurationTimer = null;
			this.rejectedCounter = null;
		}
	}

	public <T> T execute(Supplier<T> action) {
		acquirePermit();
		try {
			return action.get();
		}
		finally {
			this.semaphore.release();
		}
	}

	public int getMaxConcurrency() {
		return this.maxConcurrency;
	}

	public long getAcquireTimeoutMs() {
		return this.acquireTimeoutMs;
	}

	public int availablePermits() {
		return this.semaphore.availablePermits();
	}

	Semaphore semaphore() {
		return this.semaphore;
	}

	private void acquirePermit() {
		long startNanos = this.waitDurationTimer != null ? System.nanoTime() : 0L;
		boolean acquired;
		try {
			acquired = this.semaphore.tryAcquire(this.acquireTimeoutMs, TimeUnit.MILLISECONDS);
		}
		catch (InterruptedException ex) {
			recordWaitDuration(startNanos);
			incrementRejected();
			Thread.currentThread().interrupt();
			throw new PasswordHashingOverloadedException(
					"Password hashing interrupted while waiting for capacity",
					this.retryAfterSeconds,
					ex
			);
		}
		recordWaitDuration(startNanos);
		if (!acquired) {
			incrementRejected();
			throw new PasswordHashingOverloadedException(
					"Password hashing service is temporarily overloaded",
					this.retryAfterSeconds
			);
		}
	}

	private void recordWaitDuration(long startNanos) {
		if (this.waitDurationTimer != null) {
			this.waitDurationTimer.record(Math.max(0L, System.nanoTime() - startNanos), TimeUnit.NANOSECONDS);
		}
	}

	private void incrementRejected() {
		if (this.rejectedCounter != null) {
			this.rejectedCounter.increment();
		}
	}

}
