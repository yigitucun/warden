package com.yigitucun.warden.mfa.application;

public class InvalidMfaCodeException extends RuntimeException {

	public InvalidMfaCodeException(String message) {
		super(message);
	}

}
