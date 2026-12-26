package com.yigitucun.warden.oauth2.infrastructure;

import java.util.Collection;
import java.util.Map;
import java.util.Optional;

import com.yigitucun.warden.organization.domain.Organization;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;

public final class OrganizationParameterSupport {

	public static final String ORGANIZATION_PARAMETER = "organization";
	public static final int MAX_ORGANIZATION_LENGTH = Organization.MAX_NAME_LENGTH;
	private static final String RFC_6749_ERROR_URI = "https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1";

	private OrganizationParameterSupport() {
	}

	public static boolean hasOrganizationParameter(@Nullable HttpServletRequest request) {
		if (request == null) {
			return false;
		}
		String[] values = request.getParameterValues(ORGANIZATION_PARAMETER);
		return values != null && values.length > 0;
	}

	public static Optional<String> extractOrganization(@Nullable HttpServletRequest request) {
		if (request == null) {
			return Optional.empty();
		}
		return extractOrganizationValues(request.getParameterValues(ORGANIZATION_PARAMETER));
	}

	public static Optional<String> extractOrganizationValues(@Nullable String[] values) {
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

	public static Optional<String> extractOrganization(@Nullable Map<String, Object> additionalParameters) {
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
			return extractOrganizationValues(array);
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

	public static OAuth2Error invalidRequestError(String description) {
		return new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST, description, RFC_6749_ERROR_URI);
	}

	public static OAuth2Error accessDeniedError(String description) {
		return new OAuth2Error(OAuth2ErrorCodes.ACCESS_DENIED, description, RFC_6749_ERROR_URI);
	}

	private static String validateRawValue(@Nullable String raw) {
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

	public static final class InvalidOrganizationParameterException extends RuntimeException {

		public InvalidOrganizationParameterException(String message) {
			super(message);
		}

	}

}
