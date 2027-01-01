package com.yigitucun.warden.user.application;

import java.util.Locale;

import org.jspecify.annotations.Nullable;

/**
 * Pure canonical normalization helpers for user identifiers (emails and usernames).
 *
 * <p>Uses {@link Locale#ROOT} exclusively so case folding is deterministic regardless of the
 * JVM default locale (for example Turkish {@code I}/{@code İ} handling).
 */
public final class UserIdentifierNormalizer {

	private UserIdentifierNormalizer() {
	}

	/**
	 * Trims and lowercases an email address with {@link Locale#ROOT}, returning {@code null}
	 * when the input is {@code null} or blank.
	 */
	public static @Nullable String normalizeEmail(@Nullable String rawEmail) {
		if (rawEmail == null) {
			return null;
		}
		String trimmed = rawEmail.trim();
		if (trimmed.isEmpty()) {
			return null;
		}
		return trimmed.toLowerCase(Locale.ROOT);
	}

	/**
	 * Trims a username while preserving original casing, returning {@code null} when the input
	 * is {@code null} or blank.
	 */
	public static @Nullable String normalizeUsername(@Nullable String rawUsername) {
		if (rawUsername == null) {
			return null;
		}
		String trimmed = rawUsername.trim();
		return trimmed.isEmpty() ? null : trimmed;
	}

	/**
	 * Trims and lowercases a username with {@link Locale#ROOT} for case-insensitive lookup or
	 * tracking keys (such as suspicious-IP hashing), returning {@code null} when the input is
	 * {@code null} or blank.
	 */
	public static @Nullable String normalizeUsernameLowercase(@Nullable String rawUsername) {
		if (rawUsername == null) {
			return null;
		}
		String trimmed = rawUsername.trim();
		if (trimmed.isEmpty()) {
			return null;
		}
		return trimmed.toLowerCase(Locale.ROOT);
	}

}
