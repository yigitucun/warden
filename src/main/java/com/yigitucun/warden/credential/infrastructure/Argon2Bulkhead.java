package com.yigitucun.warden.credential.infrastructure;

import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

import com.yigitucun.warden.credential.application.PasswordHashingOverloadedException;

/**
 * Bounded semaphore bulkhead protecting CPU/memory-intensive Argon2 operations.
 * Kept separate from {@link org.springframework.security.crypto.password.PasswordEncoder}
 * so the Spring ApplicationContext registers a single {@code PasswordEncoder} bean for
 * Spring Security and Spring Authorization Server auto-detection.
 */
public class Argon2Bulkhead {

	private final int maxConcurrency;
	private final long acquireTimeoutMs;
	private final long retryAfterSeconds;
	private final Semaphore semaphore;

	public Argon2Bulkhead(int maxConcurrency, long acquireTimeoutMs) {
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
		boolean acquired;
		try {
			acquired = this.semaphore.tryAcquire(this.acquireTimeoutMs, TimeUnit.MILLISECONDS);
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			throw new PasswordHashingOverloadedException(
					"Password hashing interrupted while waiting for capacity",
					this.retryAfterSeconds,
					ex
			);
		}
		if (!acquired) {
			throw new PasswordHashingOverloadedException(
					"Password hashing service is temporarily overloaded",
					this.retryAfterSeconds
			);
		}
	}

}
