package com.yigitucun.warden.credential.infrastructure;

import java.util.Objects;
import java.util.concurrent.Semaphore;

import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Bounded concurrency bulkhead around Argon2 hashing and verification to prevent
 * CPU/memory exhaustion under concurrent authentication floods.
 */
public class Argon2BulkheadPasswordEncoder implements PasswordEncoder {

	private final PasswordEncoder delegate;
	private final Argon2Bulkhead bulkhead;

	public Argon2BulkheadPasswordEncoder(PasswordEncoder delegate, int maxConcurrency, long acquireTimeoutMs) {
		this(delegate, new Argon2Bulkhead(maxConcurrency, acquireTimeoutMs));
	}

	public Argon2BulkheadPasswordEncoder(PasswordEncoder delegate, Argon2Bulkhead bulkhead) {
		this.delegate = Objects.requireNonNull(delegate, "delegate PasswordEncoder must not be null");
		this.bulkhead = Objects.requireNonNull(bulkhead, "Argon2Bulkhead must not be null");
	}

	@Override
	public String encode(CharSequence rawPassword) {
		return this.bulkhead.execute(() -> this.delegate.encode(rawPassword));
	}

	@Override
	public boolean matches(CharSequence rawPassword, String encodedPassword) {
		return this.bulkhead.execute(() -> this.delegate.matches(rawPassword, encodedPassword));
	}

	@Override
	public boolean upgradeEncoding(String encodedPassword) {
		return this.delegate.upgradeEncoding(encodedPassword);
	}

	public int getMaxConcurrency() {
		return this.bulkhead.getMaxConcurrency();
	}

	public long getAcquireTimeoutMs() {
		return this.bulkhead.getAcquireTimeoutMs();
	}

	public int availablePermits() {
		return this.bulkhead.availablePermits();
	}

	Semaphore semaphore() {
		return this.bulkhead.semaphore();
	}

}
