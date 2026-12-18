package com.yigitucun.warden.jwk.application;

public class JwkKeyNotFoundException extends RuntimeException {

	public JwkKeyNotFoundException(String message) {
		super(message);
	}

}
