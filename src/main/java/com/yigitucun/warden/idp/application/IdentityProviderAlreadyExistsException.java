package com.yigitucun.warden.idp.application;

public class IdentityProviderAlreadyExistsException extends RuntimeException {

	public IdentityProviderAlreadyExistsException(String message) {
		super(message);
	}

	public IdentityProviderAlreadyExistsException(String message, Throwable cause) {
		super(message, cause);
	}

}
