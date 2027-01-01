package com.yigitucun.warden.organization.domain;

import java.util.Collection;
import java.util.Map;
import java.util.Optional;

import org.jspecify.annotations.Nullable;

/**
 * Pure parser and validator for the {@code organization} request parameter shared between
 * organization auth context resolution and OAuth2 protocol endpoints.
 */
public final class OrganizationParameterParser {

	public static final String ORGANIZATION_PARAMETER = "organization";
	public static final int MAX_ORGANIZATION_LENGTH = Organization.MAX_NAME_LENGTH;

	private OrganizationParameterParser() {
	}

	public static Optional<String> extractValues(@Nullable String[] values) {
		if (values == null || values.length == 0) {
			return Optional.empty();
		}
		String resolved = null;
		for (String value : values) {
			String normalized = validateRawValue(value);
			if (resolved == null) {
				resolved = normalized;
			}
			else if (!resolved.equals(normalized)) {
				throw new InvalidOrganizationParameterException("Conflicting organization parameters");
			}
		}
		return Optional.ofNullable(resolved);
	}

	public static Optional<String> extractFromMap(@Nullable Map<String, Object> additionalParameters) {
		if (additionalParameters == null || !additionalParameters.containsKey(ORGANIZATION_PARAMETER)) {
			return Optional.empty();
		}
		Object raw = additionalParameters.get(ORGANIZATION_PARAMETER);
		if (raw == null) {
			return Optional.empty();
		}
		if (raw instanceof String single) {
			return Optional.of(validateRawValue(single));
		}
		if (raw instanceof String[] array) {
			return extractValues(array);
		}
		if (raw instanceof Collection<?> collection) {
			if (collection.isEmpty()) {
				return Optional.empty();
			}
			String resolved = null;
			for (Object item : collection) {
				if (!(item instanceof String str)) {
					throw new InvalidOrganizationParameterException("Malformed organization parameter");
				}
				String normalized = validateRawValue(str);
				if (resolved == null) {
					resolved = normalized;
				}
				else if (!resolved.equals(normalized)) {
					throw new InvalidOrganizationParameterException("Conflicting organization parameters");
				}
			}
			return Optional.ofNullable(resolved);
		}
		throw new InvalidOrganizationParameterException("Malformed organization parameter");
	}

	public static String validateRawValue(@Nullable String raw) {
		if (raw == null || raw.isBlank()) {
			throw new InvalidOrganizationParameterException("Organization parameter must not be blank");
		}
		String trimmed = raw.trim();
		if (trimmed.length() > MAX_ORGANIZATION_LENGTH) {
			throw new InvalidOrganizationParameterException("Organization parameter exceeds maximum length");
		}
		for (int i = 0; i < trimmed.length(); i++) {
			char ch = trimmed.charAt(i);
			if (ch <= 0x20 || ch == 0x7F || Character.isWhitespace(ch)) {
				throw new InvalidOrganizationParameterException("Malformed organization parameter");
			}
		}
		return trimmed;
	}

	public static class InvalidOrganizationParameterException extends RuntimeException {

		public InvalidOrganizationParameterException(String message) {
			super(message);
		}

	}

}
