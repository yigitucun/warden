package com.yigitucun.warden.attackprotection.domain;

public enum TurnstileMode {
	ALWAYS,
	AFTER_FAILURES;

	public static TurnstileMode parse(String value) {
		if (value == null || value.isBlank()) {
			return AFTER_FAILURES;
		}
		return TurnstileMode.valueOf(value.trim().toUpperCase(java.util.Locale.ROOT));
	}
}
