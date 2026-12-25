package com.yigitucun.warden.client.application;

public class ClientConnectionValidationException extends RuntimeException {

	public enum ErrorCode {
		ZERO_EFFECTIVE_CONNECTIONS,
		UNKNOWN_IDENTITY_PROVIDER,
		INVALID_INPUT
	}

	private final ErrorCode errorCode;

	public ClientConnectionValidationException(ErrorCode errorCode, String message) {
		super(message);
		this.errorCode = errorCode != null ? errorCode : ErrorCode.INVALID_INPUT;
	}

	public ErrorCode getErrorCode() {
		return this.errorCode;
	}

}
