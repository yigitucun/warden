package com.yigitucun.warden.idp.domain;

import java.util.Locale;

public enum IdentityProviderProtocol {

	OIDC,
	OAUTH2;

	public boolean isOidc() {
		return this == OIDC;
	}

	public static IdentityProviderProtocol parse(String value, IdentityProviderProtocol fallback) {
		if (value == null || value.isBlank()) {
			return fallback;
		}
		String normalized = value.trim().toUpperCase(Locale.ROOT);
		for (IdentityProviderProtocol protocol : values()) {
			if (protocol.name().equals(normalized)) {
				return protocol;
			}
		}
		throw new IllegalArgumentException("Unsupported identity provider protocol: " + value);
	}

}
