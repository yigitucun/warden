package com.yigitucun.warden.realm.domain;

import java.util.Locale;

/**
 * Format used for the OpenID Connect / OAuth2 {@code sub} (subject) claim on user-authenticated tokens.
 */
public enum SubFormat {
	UUID,
	USERNAME;

	public static SubFormat parse(String raw) {
		if (raw == null || raw.isBlank()) {
			return USERNAME;
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT);
		for (SubFormat value : values()) {
			if (value.name().equals(normalized)) {
				return value;
			}
		}
		throw new IllegalArgumentException("Unsupported sub format: " + raw);
	}

}
