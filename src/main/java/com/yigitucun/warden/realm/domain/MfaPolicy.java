package com.yigitucun.warden.realm.domain;

import java.util.Locale;

/**
 * Realm-wide Multi-Factor Authentication enforcement policy.
 */
public enum MfaPolicy {
	NEVER,
	ADMINS_ONLY,
	ALWAYS;

	public boolean isEnforced() {
		return this != NEVER;
	}

	public static MfaPolicy parse(String raw) {
		if (raw == null || raw.isBlank()) {
			return NEVER;
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT);
		for (MfaPolicy value : values()) {
			if (value.name().equals(normalized)) {
				return value;
			}
		}
		throw new IllegalArgumentException("Unsupported MFA policy: " + raw);
	}

}
