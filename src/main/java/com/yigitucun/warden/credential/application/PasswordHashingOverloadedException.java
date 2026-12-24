package com.yigitucun.warden.credential.application;

public class PasswordHashingOverloadedException extends RuntimeException {

	private final long retryAfterSeconds;

	public PasswordHashingOverloadedException(String message, long retryAfterSeconds) {
		super(message);
		this.retryAfterSeconds = Math.max(1L, retryAfterSeconds);
	}

	public PasswordHashingOverloadedException(String message, long retryAfterSeconds, Throwable cause) {
		super(message, cause);
		this.retryAfterSeconds = Math.max(1L, retryAfterSeconds);
	}

	public long getRetryAfterSeconds() {
		return this.retryAfterSeconds;
	}

}
