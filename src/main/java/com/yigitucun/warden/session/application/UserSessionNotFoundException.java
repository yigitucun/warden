package com.yigitucun.warden.session.application;

public class UserSessionNotFoundException extends RuntimeException {

	public UserSessionNotFoundException(String message) {
		super(message);
	}

}
