package com.yigitucun.warden.organization.application;

public class OrganizationValidationException extends RuntimeException {

	private final String messageKey;
	private final Object[] messageArgs;

	public OrganizationValidationException(String message) {
		super(message);
		this.messageKey = null;
		this.messageArgs = new Object[0];
	}

	public OrganizationValidationException(String message, Throwable cause) {
		super(message, cause);
		this.messageKey = null;
		this.messageArgs = new Object[0];
	}

	public OrganizationValidationException(String message, String messageKey, Object... messageArgs) {
		super(message);
		this.messageKey = messageKey;
		this.messageArgs = messageArgs != null ? messageArgs.clone() : new Object[0];
	}

	public String messageKey() {
		return this.messageKey;
	}

	public Object[] messageArgs() {
		return this.messageArgs.clone();
	}

}
