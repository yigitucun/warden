package com.yigitucun.warden.idp.application;

public class FederatedAuthenticationException extends RuntimeException {

	private final String auditReason;

	public FederatedAuthenticationException(String auditReason, String message) {
		super(message);
		this.auditReason = auditReason;
	}

	public FederatedAuthenticationException(String auditReason, String message, Throwable cause) {
		super(message, cause);
		this.auditReason = auditReason;
	}

	public String getAuditReason() {
		return this.auditReason;
	}

}
