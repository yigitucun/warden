package com.yigitucun.warden.organization.domain;

import java.util.Locale;

public enum ThirdPartyAccessPolicy {
	BLOCK,
	ALLOW;

	public static ThirdPartyAccessPolicy parse(String raw) {
		if (raw == null || raw.isBlank()) {
			return BLOCK;
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT);
		try {
			return valueOf(normalized);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException("Unsupported third-party access policy: " + raw);
		}
	}

}
