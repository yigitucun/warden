package com.yigitucun.warden.client.application;

public class OAuth2ClientAlreadyExistsException extends RuntimeException {

	public OAuth2ClientAlreadyExistsException(String message) {
		super(message);
	}

	public OAuth2ClientAlreadyExistsException(String message, Throwable cause) {
		super(message, cause);
	}

}
