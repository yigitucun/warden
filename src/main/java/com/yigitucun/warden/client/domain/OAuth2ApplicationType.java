package com.yigitucun.warden.client.domain;

import java.util.Locale;

public enum OAuth2ApplicationType {
	REGULAR_WEB,
	SPA,
	NATIVE,
	M2M,
	GENERIC;

	public static OAuth2ApplicationType parse(String raw) {
		if (raw == null || raw.isBlank()) {
			return GENERIC;
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT);
		try {
			return valueOf(normalized);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException("Unsupported application type: " + raw);
		}
	}

}
