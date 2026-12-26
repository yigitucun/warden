package com.yigitucun.warden.invitation.application;

public class InvitationResendCooldownException extends RuntimeException {

	private final long retryAfterSeconds;

	public InvitationResendCooldownException(String message, long retryAfterSeconds) {
		super(message);
		this.retryAfterSeconds = Math.max(1L, retryAfterSeconds);
	}

	public long getRetryAfterSeconds() {
		return this.retryAfterSeconds;
	}

}
