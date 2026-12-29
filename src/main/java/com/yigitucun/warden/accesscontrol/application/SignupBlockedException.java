package com.yigitucun.warden.accesscontrol.application;

public class SignupBlockedException extends RuntimeException {

	private final SignupAccessDecision decision;

	public SignupBlockedException(SignupAccessDecision decision, String message) {
		super(message);
		this.decision = decision;
	}

	public SignupAccessDecision getDecision() {
		return this.decision;
	}

}
