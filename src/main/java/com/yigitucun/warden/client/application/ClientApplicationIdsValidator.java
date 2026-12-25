package com.yigitucun.warden.client.application;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

public final class ClientApplicationIdsValidator {

	public static final int MAX_IOS_TEAM_ID_LENGTH = 32;
	public static final int MAX_BUNDLE_OR_PACKAGE_LENGTH = 255;
	public static final int MAX_ANDROID_FINGERPRINTS = 20;

	private static final Pattern IOS_TEAM_ID_PATTERN = Pattern.compile("^[A-Z0-9]{10}$");
	private static final Pattern IOS_BUNDLE_ID_PATTERN = Pattern.compile("^[a-zA-Z0-9-]+(\\.[a-zA-Z0-9-]+)+$");
	private static final Pattern ANDROID_PACKAGE_NAME_PATTERN = Pattern.compile("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$");
	private static final Pattern ANDROID_SHA256_FINGERPRINT_PATTERN = Pattern.compile("^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$");
	private static final Pattern FINGERPRINT_SPLIT_PATTERN = Pattern.compile("[\\r\\n,]+");
	private static final Pattern LINE_SPLIT_PATTERN = Pattern.compile("\\r?\\n");

	private ClientApplicationIdsValidator() {
	}

	public record NormalizedApplicationIds(
			String iosTeamId,
			String iosBundleId,
			String androidPackageName,
			String androidSha256Fingerprints
	) {
	}

	public static String normalizeIosTeamId(String raw) {
		if (raw == null || raw.isBlank()) {
			return null;
		}
		String normalized = raw.trim();
		if (normalized.length() > MAX_IOS_TEAM_ID_LENGTH || !IOS_TEAM_ID_PATTERN.matcher(normalized).matches()) {
			throw new IllegalArgumentException("iOS Team ID must be 10 uppercase alphanumeric characters");
		}
		return normalized;
	}

	public static String normalizeIosBundleId(String raw) {
		if (raw == null || raw.isBlank()) {
			return null;
		}
		String normalized = raw.trim();
		if (normalized.length() > MAX_BUNDLE_OR_PACKAGE_LENGTH || !IOS_BUNDLE_ID_PATTERN.matcher(normalized).matches()) {
			throw new IllegalArgumentException("iOS Bundle ID must be a valid reverse-DNS identifier (e.g. com.example.app)");
		}
		return normalized;
	}

	public static String normalizeAndroidPackageName(String raw) {
		if (raw == null || raw.isBlank()) {
			return null;
		}
		String normalized = raw.trim();
		if (normalized.length() > MAX_BUNDLE_OR_PACKAGE_LENGTH || !ANDROID_PACKAGE_NAME_PATTERN.matcher(normalized).matches()) {
			throw new IllegalArgumentException("Android package name must be a valid Java/Android package (e.g. com.example.app)");
		}
		return normalized;
	}

	public static String normalizeAndroidSha256Fingerprints(String raw) {
		if (raw == null || raw.isBlank()) {
			return null;
		}
		String[] parts = FINGERPRINT_SPLIT_PATTERN.split(raw);
		List<String> tokens = new ArrayList<>(parts.length);
		for (String part : parts) {
			String trimmed = part.trim();
			if (!trimmed.isEmpty()) {
				tokens.add(trimmed);
			}
		}
		return normalizeAndroidSha256Fingerprints(tokens);
	}

	public static String normalizeAndroidSha256Fingerprints(List<String> rawList) {
		if (rawList == null || rawList.isEmpty()) {
			return null;
		}
		Set<String> normalized = new LinkedHashSet<>();
		for (String entry : rawList) {
			if (entry == null) {
				throw new IllegalArgumentException("Android SHA-256 fingerprint must be 32 colon-separated hex bytes");
			}
			String trimmed = entry.trim();
			if (trimmed.isEmpty()) {
				continue;
			}
			if (!ANDROID_SHA256_FINGERPRINT_PATTERN.matcher(trimmed).matches()) {
				throw new IllegalArgumentException("Android SHA-256 fingerprint must be 32 colon-separated hex bytes");
			}
			normalized.add(trimmed.toUpperCase(Locale.ROOT));
			if (normalized.size() > MAX_ANDROID_FINGERPRINTS) {
				throw new IllegalArgumentException("Android SHA-256 fingerprints must not exceed 20 entries");
			}
		}
		if (normalized.isEmpty()) {
			return null;
		}
		return String.join("\n", normalized);
	}

	public static List<String> toFingerprintList(String stored) {
		if (stored == null || stored.isBlank()) {
			return List.of();
		}
		String[] lines = LINE_SPLIT_PATTERN.split(stored);
		List<String> result = new ArrayList<>(lines.length);
		for (String line : lines) {
			String trimmed = line.trim();
			if (!trimmed.isEmpty()) {
				result.add(trimmed);
			}
		}
		return List.copyOf(result);
	}

	public static NormalizedApplicationIds validate(
			String iosTeamId,
			String iosBundleId,
			String androidPackageName,
			String androidSha256Fingerprints
	) {
		return new NormalizedApplicationIds(
				normalizeIosTeamId(iosTeamId),
				normalizeIosBundleId(iosBundleId),
				normalizeAndroidPackageName(androidPackageName),
				normalizeAndroidSha256Fingerprints(androidSha256Fingerprints)
		);
	}

}
