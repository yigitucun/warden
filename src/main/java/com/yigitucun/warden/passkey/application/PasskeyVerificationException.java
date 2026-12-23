package com.yigitucun.warden.passkey.application;

public class PasskeyVerificationException extends PasskeyException {

	public PasskeyVerificationException(String message) {
		super(message);
	}

	public PasskeyVerificationException(String message, Throwable cause) {
		super(message, cause);
	}

}
