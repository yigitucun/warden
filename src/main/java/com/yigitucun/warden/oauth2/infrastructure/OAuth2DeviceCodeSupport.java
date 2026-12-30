package com.yigitucun.warden.oauth2.infrastructure;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;

import org.jspecify.annotations.Nullable;
import org.springframework.security.oauth2.core.OAuth2UserCode;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;

/**
 * Helpers for RFC 8628 device authorization user codes.
 * Uses an unambiguous 31-character uppercase alphabet excluding {@code 0}, {@code O}, {@code 1}, {@code I}, and {@code L}.
 */
public final class OAuth2DeviceCodeSupport {

	public static final String USER_CODE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";
	public static final int USER_CODE_LENGTH = 8;
	public static final String USER_CODE_TOKEN_TYPE_VALUE = "user_code";
	public static final OAuth2TokenType USER_CODE_TOKEN_TYPE = new OAuth2TokenType(USER_CODE_TOKEN_TYPE_VALUE);
	public static final int MAX_POLLING_INTERVAL_SECONDS = 60;
	public static final int SLOW_DOWN_BACKOFF_INCREMENT_SECONDS = 5;

	private static final SecureRandom SECURE_RANDOM = new SecureRandom();
	private static final boolean[] ALLOWED_ASCII = buildAllowedTable();

	private OAuth2DeviceCodeSupport() {
	}

	/**
	 * Generates an unbiased random user code formatted as {@code XXXX-XXXX}.
	 */
	public static String generateUserCode() {
		int alphabetSize = USER_CODE_ALPHABET.length();
		StringBuilder sb = new StringBuilder(USER_CODE_LENGTH + 1);
		for (int i = 0; i < USER_CODE_LENGTH; i++) {
			if (i == 4) {
				sb.append('-');
			}
			sb.append(USER_CODE_ALPHABET.charAt(SECURE_RANDOM.nextInt(alphabetSize)));
		}
		return sb.toString();
	}

	/**
	 * Normalizes user input (case-insensitive under {@link Locale#ROOT}, ignoring spaces and hyphens)
	 * into canonical {@code XXXX-XXXX} form. Returns {@code null} if the input is blank, wrong length,
	 * or contains disallowed characters.
	 */
	public static @Nullable String normalizeUserCode(@Nullable String raw) {
		if (raw == null || raw.isBlank()) {
			return null;
		}
		String upper = raw.toUpperCase(Locale.ROOT);
		StringBuilder compact = new StringBuilder(USER_CODE_LENGTH);
		for (int i = 0; i < upper.length(); i++) {
			char c = upper.charAt(i);
			if (c == '-' || Character.isWhitespace(c)) {
				continue;
			}
			if (c >= 128 || !ALLOWED_ASCII[c]) {
				return null;
			}
			compact.append(c);
			if (compact.length() > USER_CODE_LENGTH) {
				return null;
			}
		}
		if (compact.length() != USER_CODE_LENGTH) {
			return null;
		}
		return compact.substring(0, 4) + '-' + compact.substring(4, 8);
	}

	/**
	 * Creates an {@link OAuth2TokenGenerator} producing unambiguous {@code XXXX-XXXX} user codes
	 * with the registered client's configured device code TTL.
	 */
	public static OAuth2TokenGenerator<OAuth2UserCode> createUserCodeGenerator() {
		return context -> {
			if (context.getTokenType() == null
					|| !USER_CODE_TOKEN_TYPE_VALUE.equals(context.getTokenType().getValue())) {
				return null;
			}
			Duration ttl = context.getRegisteredClient().getTokenSettings().getDeviceCodeTimeToLive();
			Instant issuedAt = Instant.now();
			Instant expiresAt = issuedAt.plus(ttl);
			return new OAuth2UserCode(generateUserCode(), issuedAt, expiresAt);
		};
	}

	private static boolean[] buildAllowedTable() {
		boolean[] table = new boolean[128];
		for (int i = 0; i < USER_CODE_ALPHABET.length(); i++) {
			table[USER_CODE_ALPHABET.charAt(i)] = true;
		}
		return table;
	}

}
