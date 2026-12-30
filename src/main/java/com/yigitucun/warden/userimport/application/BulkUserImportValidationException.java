package com.yigitucun.warden.userimport.application;

public class BulkUserImportValidationException extends RuntimeException {

	public BulkUserImportValidationException(String message) {
		super(message);
	}

	public BulkUserImportValidationException(String message, Throwable cause) {
		super(message, cause);
	}

}
