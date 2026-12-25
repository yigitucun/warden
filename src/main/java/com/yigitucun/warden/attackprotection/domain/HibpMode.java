package com.yigitucun.warden.attackprotection.domain;

public enum HibpMode {
	OFF,
	WARN,
	BLOCK;

	public static HibpMode parse(String value) {
		if (value == null || value.isBlank()) {
			return OFF;
		}
		return HibpMode.valueOf(value.trim().toUpperCase(java.util.Locale.ROOT));
	}
}
