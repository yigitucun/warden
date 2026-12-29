package com.yigitucun.warden.accesscontrol.domain;

import java.util.Locale;

public enum AccessRuleType {

	ALLOW,
	BLOCK;

	public static AccessRuleType parse(String raw) {
		if (raw == null || raw.isBlank()) {
			throw new IllegalArgumentException("Rule type must not be blank");
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT);
		for (AccessRuleType type : values()) {
			if (type.name().equals(normalized)) {
				return type;
			}
		}
		throw new IllegalArgumentException("Invalid access rule type: " + raw);
	}

}
