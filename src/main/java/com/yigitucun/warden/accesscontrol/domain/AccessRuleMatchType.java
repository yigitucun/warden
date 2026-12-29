package com.yigitucun.warden.accesscontrol.domain;

import java.util.Locale;

public enum AccessRuleMatchType {

	EMAIL,
	DOMAIN;

	public static AccessRuleMatchType parse(String raw) {
		if (raw == null || raw.isBlank()) {
			throw new IllegalArgumentException("Match type must not be blank");
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT);
		for (AccessRuleMatchType type : values()) {
			if (type.name().equals(normalized)) {
				return type;
			}
		}
		throw new IllegalArgumentException("Invalid access rule match type: " + raw);
	}

}
