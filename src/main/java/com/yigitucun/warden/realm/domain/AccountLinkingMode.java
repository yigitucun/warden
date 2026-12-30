package com.yigitucun.warden.realm.domain;

import java.util.Locale;

/**
 * Controls how federated logins interact with existing local accounts sharing the same email address.
 */
public enum AccountLinkingMode {

	/**
	 * Never auto-link on email match during federated login. Users must authenticate with an existing
	 * method and explicitly link additional providers from the Account Portal.
	 */
	MANUAL_ONLY,

	/**
	 * Automatically link a federated identity on email match only when both the upstream identity
	 * provider asserts {@code email_verified = true} and the existing Warden user's email is verified.
	 */
	VERIFIED_EMAIL_AUTO;

	public static AccountLinkingMode parse(String raw) {
		if (raw == null || raw.isBlank()) {
			return MANUAL_ONLY;
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT).replace('-', '_');
		for (AccountLinkingMode mode : values()) {
			if (mode.name().equals(normalized)) {
				return mode;
			}
		}
		throw new IllegalArgumentException("Invalid account linking mode: " + raw);
	}

}
