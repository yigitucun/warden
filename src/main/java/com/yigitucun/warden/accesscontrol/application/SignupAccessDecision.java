package com.yigitucun.warden.accesscontrol.application;

public enum SignupAccessDecision {
	ALLOWED,
	BLOCKED_IDENTIFIER,
	BLOCKED_DISPOSABLE,
	BLOCKED_SUBADDRESS,
	BLOCKED_NOT_ALLOWLISTED,
	BLOCKED_ACCESS_MODE;

	public boolean isAllowed() {
		return this == ALLOWED;
	}
}
