package com.yigitucun.warden.group.application;

public class GroupAlreadyExistsException extends RuntimeException {

	public GroupAlreadyExistsException(String message) {
		super(message);
	}

	public GroupAlreadyExistsException(String message, Throwable cause) {
		super(message, cause);
	}

}
