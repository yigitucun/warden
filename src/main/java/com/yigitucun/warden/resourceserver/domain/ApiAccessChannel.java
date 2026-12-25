package com.yigitucun.warden.resourceserver.domain;

import java.util.Locale;

public enum ApiAccessChannel {
	USER_DELEGATED,
	CLIENT_M2M;

	public static ApiAccessChannel parse(String raw) {
		if (raw == null || raw.isBlank()) {
			throw new IllegalArgumentException("API access channel must not be blank");
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT);
		return switch (normalized) {
			case "USER_DELEGATED" -> USER_DELEGATED;
			case "CLIENT_M2M" -> CLIENT_M2M;
			default -> throw new IllegalArgumentException("Unsupported API access channel: " + raw);
		};
	}

}
