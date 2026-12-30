package com.yigitucun.warden.idp.application;

public class FederatedIdentityConflictException extends RuntimeException {

	private final String reason;

	public FederatedIdentityConflictException(String reason, String message) {
		super(message);
		this.reason = reason;
	}

	public FederatedIdentityConflictException(String reason, String message, Throwable cause) {
		super(message, cause);
		this.reason = reason;
	}

	public String getReason() {
		return this.reason;
	}

}
