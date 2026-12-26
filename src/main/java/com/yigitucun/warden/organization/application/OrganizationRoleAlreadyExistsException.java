package com.yigitucun.warden.organization.application;

public class OrganizationRoleAlreadyExistsException extends RuntimeException {

	public OrganizationRoleAlreadyExistsException(String message) {
		super(message);
	}

	public OrganizationRoleAlreadyExistsException(String message, Throwable cause) {
		super(message, cause);
	}

}
