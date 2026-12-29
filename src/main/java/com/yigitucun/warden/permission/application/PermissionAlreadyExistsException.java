package com.yigitucun.warden.permission.application;

public class PermissionAlreadyExistsException extends RuntimeException {

	public PermissionAlreadyExistsException(String message) {
		super(message);
	}

	public PermissionAlreadyExistsException(String message, Throwable cause) {
		super(message, cause);
	}

}
