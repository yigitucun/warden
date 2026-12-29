package com.yigitucun.warden.client.domain;

import java.util.Locale;

public enum ClaimTemplateSource {
	USER_PUBLIC_METADATA,
	USER_PRIVATE_METADATA,
	USER_ROLES,
	USER_PERMISSIONS,
	USER_GROUPS,
	USER_EMAIL,
	USER_USERNAME,
	ORGANIZATION_ID,
	ORGANIZATION_SLUG,
	ORGANIZATION_ROLE,
	STATIC;

	public boolean requiresPath() {
		return this == USER_PUBLIC_METADATA || this == USER_PRIVATE_METADATA;
	}

	public boolean requiresStaticValue() {
		return this == STATIC;
	}

	public boolean isUserSourced() {
		return this == USER_PUBLIC_METADATA
				|| this == USER_PRIVATE_METADATA
				|| this == USER_ROLES
				|| this == USER_PERMISSIONS
				|| this == USER_GROUPS
				|| this == USER_EMAIL
				|| this == USER_USERNAME;
	}

	public boolean isOrganizationSourced() {
		return this == ORGANIZATION_ID
				|| this == ORGANIZATION_SLUG
				|| this == ORGANIZATION_ROLE;
	}

	public static ClaimTemplateSource parse(String raw) {
		if (raw == null || raw.isBlank()) {
			throw new IllegalArgumentException("Claim template source is required");
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT);
		try {
			return ClaimTemplateSource.valueOf(normalized);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException("Unsupported claim template source: " + raw, ex);
		}
	}

}
