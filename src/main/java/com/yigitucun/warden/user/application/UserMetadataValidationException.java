package com.yigitucun.warden.user.application;

public class UserMetadataValidationException extends IllegalArgumentException {

	public UserMetadataValidationException(String message) {
		super(message);
	}

	public UserMetadataValidationException(String message, Throwable cause) {
		super(message, cause);
	}

}
