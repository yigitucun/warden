package com.yigitucun.warden.organization.domain;

import java.util.Locale;

public enum OrganizationDomainStatus {
	PENDING,
	VERIFIED,
	FAILED;

	public static OrganizationDomainStatus parse(String raw) {
		if (raw == null || raw.isBlank()) {
			return PENDING;
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT);
		try {
			return valueOf(normalized);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException("Unsupported organization domain status: " + raw);
		}
	}

}
