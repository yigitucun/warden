package com.yigitucun.warden.organization.application;

public class OrganizationValidationException extends RuntimeException {

	public OrganizationValidationException(String message) {
		super(message);
	}

	public OrganizationValidationException(String message, Throwable cause) {
		super(message, cause);
	}

}
