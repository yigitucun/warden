package com.yigitucun.warden.organization.application;

public class OrganizationAlreadyExistsException extends RuntimeException {

	public OrganizationAlreadyExistsException(String message) {
		super(message);
	}

	public OrganizationAlreadyExistsException(String message, Throwable cause) {
		super(message, cause);
	}

}
