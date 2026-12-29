package com.yigitucun.warden.client.application;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

import com.yigitucun.warden.client.domain.ClaimTemplateRule;
import com.yigitucun.warden.client.domain.ClaimTemplateSource;
import com.yigitucun.warden.client.domain.ClaimTemplateTarget;

public final class ClaimTemplateValidator {

	public static final int MAX_RULES_PER_CLIENT = 25;
	public static final int MAX_CLAIM_NAME_LENGTH = 128;
	public static final int MAX_PATH_LENGTH = 128;
	public static final int MAX_PATH_DEPTH = 5;
	public static final int MAX_STATIC_VALUE_LENGTH = 256;

	private static final Pattern CLAIM_NAME_PATTERN = Pattern.compile("^[a-zA-Z0-9_.:/-]+$");
	private static final Pattern PATH_PATTERN = Pattern.compile("^[a-zA-Z0-9_.-]+$");

	private ClaimTemplateValidator() {
	}

	public static List<ClaimTemplateRule> validate(List<ClaimTemplateRule> rules) {
		if (rules == null || rules.isEmpty()) {
			return List.of();
		}
		if (rules.size() > MAX_RULES_PER_CLIENT) {
			throw new ClaimTemplateValidationException(
					"Claim templates must not exceed " + MAX_RULES_PER_CLIENT + " rules per client");
		}
		List<ClaimTemplateRule> normalized = new ArrayList<>(rules.size());
		for (ClaimTemplateRule rule : rules) {
			ClaimTemplateRule validRule = validateRule(rule);
			for (ClaimTemplateRule existing : normalized) {
				if (existing.claimName().equalsIgnoreCase(validRule.claimName())
						&& existing.target().overlaps(validRule.target())) {
					throw new ClaimTemplateValidationException(
							"Duplicate claim template for claim '" + validRule.claimName()
									+ "' targeting overlapping token types");
				}
			}
			normalized.add(validRule);
		}
		return List.copyOf(normalized);
	}

	public static ClaimTemplateRule validateRule(ClaimTemplateRule rule) {
		if (rule == null) {
			throw new ClaimTemplateValidationException("Claim template rule must not be null");
		}
		String claimName = normalizeClaimName(rule.claimName());
		ClaimTemplateSource source = rule.source();
		if (source == null) {
			throw new ClaimTemplateValidationException("Claim template source is required");
		}
		ClaimTemplateTarget target = rule.target() != null ? rule.target() : ClaimTemplateTarget.ACCESS_TOKEN;

		String path = null;
		Object staticValue = null;

		if (source.requiresPath()) {
			path = normalizePath(rule.path());
		}
		else if (rule.path() != null && !rule.path().isBlank()) {
			throw new ClaimTemplateValidationException(
					"Metadata path is only supported for USER_PUBLIC_METADATA and USER_PRIVATE_METADATA sources");
		}

		if (source.requiresStaticValue()) {
			staticValue = normalizeStaticValue(rule.staticValue());
		}
		else if (rule.staticValue() != null) {
			throw new ClaimTemplateValidationException(
					"Static value is only supported for STATIC source");
		}

		return new ClaimTemplateRule(claimName, source, path, staticValue, target);
	}

	private static String normalizeClaimName(String rawClaimName) {
		if (rawClaimName == null || rawClaimName.isBlank()) {
			throw new ClaimTemplateValidationException("Claim name must not be blank");
		}
		String trimmed = rawClaimName.trim();
		if (trimmed.length() > MAX_CLAIM_NAME_LENGTH) {
			throw new ClaimTemplateValidationException(
					"Claim name must not exceed " + MAX_CLAIM_NAME_LENGTH + " characters");
		}
		if (!CLAIM_NAME_PATTERN.matcher(trimmed).matches()) {
			throw new ClaimTemplateValidationException(
					"Claim name contains invalid characters: " + trimmed);
		}
		if (ClaimTemplateRule.isReservedClaim(trimmed)) {
			throw new ClaimTemplateValidationException(
					"Claim name '" + trimmed.toLowerCase(Locale.ROOT) + "' is reserved and cannot be overwritten");
		}
		return trimmed;
	}

	private static String normalizePath(String rawPath) {
		if (rawPath == null || rawPath.isBlank()) {
			throw new ClaimTemplateValidationException("Metadata path is required for metadata claim sources");
		}
		String trimmed = rawPath.trim();
		if (trimmed.length() > MAX_PATH_LENGTH) {
			throw new ClaimTemplateValidationException(
					"Metadata path must not exceed " + MAX_PATH_LENGTH + " characters");
		}
		if (!PATH_PATTERN.matcher(trimmed).matches()) {
			throw new ClaimTemplateValidationException(
					"Metadata path contains invalid characters: " + trimmed);
		}
		if (trimmed.startsWith(".") || trimmed.endsWith(".") || trimmed.contains("..")) {
			throw new ClaimTemplateValidationException(
					"Metadata path must not start/end with a dot or contain consecutive dots: " + trimmed);
		}
		String[] segments = trimmed.split("\\.");
		if (segments.length > MAX_PATH_DEPTH) {
			throw new ClaimTemplateValidationException(
					"Metadata path must not exceed " + MAX_PATH_DEPTH + " levels");
		}
		return trimmed;
	}

	private static Object normalizeStaticValue(Object rawValue) {
		if (rawValue == null) {
			throw new ClaimTemplateValidationException("Static value is required for STATIC claim source");
		}
		if (rawValue instanceof Boolean boolValue) {
			return boolValue;
		}
		if (rawValue instanceof String strValue) {
			String trimmed = strValue.trim();
			if (trimmed.isEmpty()) {
				throw new ClaimTemplateValidationException("Static value must not be empty");
			}
			if (trimmed.length() > MAX_STATIC_VALUE_LENGTH) {
				throw new ClaimTemplateValidationException(
						"Static value must not exceed " + MAX_STATIC_VALUE_LENGTH + " characters");
			}
			return trimmed;
		}
		throw new ClaimTemplateValidationException(
				"Static value must be a string or boolean");
	}

}
