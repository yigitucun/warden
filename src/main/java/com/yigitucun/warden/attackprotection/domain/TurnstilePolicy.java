package com.yigitucun.warden.attackprotection.domain;

import java.util.Locale;

public enum TurnstilePolicy {
	NEVER,
	AFTER_FAILURES,
	ALWAYS;

	public static TurnstilePolicy parse(String value) {
		if (value == null || value.isBlank()) {
			return NEVER;
		}
		return TurnstilePolicy.valueOf(value.trim().toUpperCase(Locale.ROOT));
	}
}
