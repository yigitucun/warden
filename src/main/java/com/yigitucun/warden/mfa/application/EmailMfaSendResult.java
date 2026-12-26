package com.yigitucun.warden.mfa.application;

public record EmailMfaSendResult(
		Status status,
		long cooldownRemainingSeconds,
		String maskedEmail
) {

	public enum Status {
		SENT,
		COOLDOWN,
		UNAVAILABLE
	}

}
