package com.yigitucun.warden.organization.application;

public class OrganizationDomainConflictException extends RuntimeException {

	public OrganizationDomainConflictException(String message) {
		super(message);
	}

	public OrganizationDomainConflictException(String message, Throwable cause) {
		super(message, cause);
	}

}
