package com.yigitucun.warden.attackprotection.domain;

import java.util.Locale;

public enum HibpAction {
	WARN,
	BLOCK;

	public static HibpAction parse(String value) {
		if (value == null || value.isBlank()) {
			return WARN;
		}
		return HibpAction.valueOf(value.trim().toUpperCase(Locale.ROOT));
	}
}
