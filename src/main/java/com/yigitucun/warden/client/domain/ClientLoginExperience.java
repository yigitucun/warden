package com.yigitucun.warden.client.domain;

import java.util.Locale;

public enum ClientLoginExperience {
	INDIVIDUALS,
	BUSINESS_USERS,
	BOTH;

	public static ClientLoginExperience parse(String raw) {
		if (raw == null || raw.isBlank()) {
			return INDIVIDUALS;
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT);
		try {
			return valueOf(normalized);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException("Unsupported login experience: " + raw);
		}
	}

}
