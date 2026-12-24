package com.yigitucun.warden.credential.application;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Constant-time SHA-256 encoder strictly for server-generated high-entropy secrets
 * (such as 256-bit CSPRNG OAuth2 client secrets). Never use for user passwords or
 * caller-supplied secrets.
 */
public final class Sha256SecretPasswordEncoder implements PasswordEncoder {

	public static final String ENCODING_ID = "sha256";
	public static final String PREFIX = "{" + ENCODING_ID + "}";

	private static final int EXPECTED_HEX_LENGTH = 64;
	private static final HexFormat HEX_FORMAT = HexFormat.of();

	@Override
	public String encode(CharSequence rawSecret) {
		if (rawSecret == null) {
			throw new IllegalArgumentException("Raw secret must not be null");
		}
		return HEX_FORMAT.formatHex(sha256(rawSecret.toString()));
	}

	public static String encodePrefixed(String rawSecret) {
		if (rawSecret == null || rawSecret.isEmpty()) {
			throw new IllegalArgumentException("Raw secret must not be empty");
		}
		return PREFIX + HEX_FORMAT.formatHex(sha256(rawSecret));
	}

	@Override
	public boolean matches(CharSequence rawSecret, String encodedSecret) {
		if (rawSecret == null || rawSecret.isEmpty() || encodedSecret == null || encodedSecret.isEmpty()) {
			return false;
		}
		String hex = encodedSecret.startsWith(PREFIX)
				? encodedSecret.substring(PREFIX.length())
				: encodedSecret;
		if (hex.length() != EXPECTED_HEX_LENGTH) {
			return false;
		}
		byte[] expected;
		try {
			expected = HEX_FORMAT.parseHex(hex);
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
		byte[] actual = sha256(rawSecret.toString());
		return MessageDigest.isEqual(actual, expected);
	}

	private static byte[] sha256(String value) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			return digest.digest(value.getBytes(StandardCharsets.UTF_8));
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-256 algorithm is not available", ex);
		}
	}

}
