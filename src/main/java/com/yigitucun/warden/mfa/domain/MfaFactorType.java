package com.yigitucun.warden.mfa.domain;

import java.util.Locale;

/**
 * Interactive second-factor authentication methods offered during login MFA verification.
 */
public enum MfaFactorType {
	TOTP("totp"),
	EMAIL("email"),
	WEBAUTHN("webauthn");

	private final String slug;

	MfaFactorType(String slug) {
		this.slug = slug;
	}

	public String slug() {
		return this.slug;
	}

	public static MfaFactorType parse(String raw) {
		if (raw == null || raw.isBlank()) {
			return null;
		}
		String normalized = raw.trim().toLowerCase(Locale.ROOT);
		for (MfaFactorType value : values()) {
			if (value.slug.equals(normalized) || value.name().toLowerCase(Locale.ROOT).equals(normalized)) {
				return value;
			}
		}
		return null;
	}

}
