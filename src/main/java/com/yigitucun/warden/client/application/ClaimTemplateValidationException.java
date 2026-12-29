package com.yigitucun.warden.client.application;

public class ClaimTemplateValidationException extends IllegalArgumentException {

	public ClaimTemplateValidationException(String message) {
		super(message);
	}

	public ClaimTemplateValidationException(String message, Throwable cause) {
		super(message, cause);
	}

}
