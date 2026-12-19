package com.yigitucun.warden.credential.application;

import java.util.List;

public class PasswordPolicyViolationException extends IllegalArgumentException {

	public enum Violation {
		TOO_SHORT,
		MISSING_UPPERCASE,
		MISSING_LOWERCASE,
		MISSING_DIGIT,
		MISSING_SPECIAL
	}

	private final List<Violation> violations;
	private final int minLength;

	public PasswordPolicyViolationException(List<Violation> violations, int minLength) {
		super(buildMessage(violations, minLength));
		this.violations = List.copyOf(violations);
		this.minLength = minLength;
	}

	public List<Violation> getViolations() {
		return this.violations;
	}

	public int getMinLength() {
		return this.minLength;
	}

	private static String buildMessage(List<Violation> violations, int minLength) {
		return "Password does not satisfy realm policy (minLength=" + minLength + ", violations=" + violations + ")";
	}

}
