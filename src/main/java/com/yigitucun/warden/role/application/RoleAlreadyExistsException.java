package com.yigitucun.warden.role.application;

public class RoleAlreadyExistsException extends RuntimeException {

	public RoleAlreadyExistsException(String message) {
		super(message);
	}

	public RoleAlreadyExistsException(String message, Throwable cause) {
		super(message, cause);
	}

}
