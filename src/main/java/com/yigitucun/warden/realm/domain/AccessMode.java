package com.yigitucun.warden.realm.domain;

import java.util.Locale;

public enum AccessMode {

	OPEN,
	INVITE_ONLY,
	WAITLIST;

	public static AccessMode parse(String raw) {
		if (raw == null || raw.isBlank()) {
			return INVITE_ONLY;
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT).replace('-', '_');
		for (AccessMode mode : values()) {
			if (mode.name().equals(normalized)) {
				return mode;
			}
		}
		throw new IllegalArgumentException("Invalid access mode: " + raw);
	}

	public static AccessMode fromRegistrationEnabled(boolean registrationEnabled) {
		return registrationEnabled ? OPEN : INVITE_ONLY;
	}

}
