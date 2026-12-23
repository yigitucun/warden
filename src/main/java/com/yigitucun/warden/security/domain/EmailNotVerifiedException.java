package com.yigitucun.warden.security.domain;

import java.io.Serial;

import org.springframework.security.authentication.AccountStatusException;

public class EmailNotVerifiedException extends AccountStatusException {

	@Serial
	private static final long serialVersionUID = 1L;

	public EmailNotVerifiedException(String msg) {
		super(msg);
	}

	public EmailNotVerifiedException(String msg, Throwable cause) {
		super(msg, cause);
	}

}
