package com.yigitucun.warden.attackprotection.domain;

public enum TurnstileFlow {
	LOGIN("login"),
	SIGNUP("signup"),
	PASSWORD_RESET("password_reset");

	private final String actionName;

	TurnstileFlow(String actionName) {
		this.actionName = actionName;
	}

	public String actionName() {
		return this.actionName;
	}
}
