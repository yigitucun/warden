package com.yigitucun.warden.attackprotection.domain;

import java.util.Locale;

public enum IpThrottleMode {
	MONITORING,
	ACTIVE;

	public static IpThrottleMode parse(String value) {
		if (value == null || value.isBlank()) {
			return ACTIVE;
		}
		return IpThrottleMode.valueOf(value.trim().toUpperCase(Locale.ROOT));
	}
}
