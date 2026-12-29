package com.yigitucun.warden.delegatedadmin.domain;

import java.util.Locale;

public enum DelegatedAdminAccessLevel {
	REALM_ADMIN,
	REALM_VIEWER;

	public boolean isWriteAllowed() {
		return this == REALM_ADMIN;
	}

	public static DelegatedAdminAccessLevel parse(String raw) {
		if (raw == null || raw.isBlank()) {
			throw new IllegalArgumentException("Access level must be REALM_ADMIN or REALM_VIEWER");
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT);
		for (DelegatedAdminAccessLevel level : values()) {
			if (level.name().equals(normalized)) {
				return level;
			}
		}
		throw new IllegalArgumentException("Unsupported delegated admin access level: " + raw);
	}
}
