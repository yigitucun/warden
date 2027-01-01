package com.yigitucun.warden.oauth2.infrastructure;

import java.util.Map;
import java.util.Optional;

import com.yigitucun.warden.organization.domain.OrganizationParameterParser;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;

public final class OrganizationParameterSupport {

	public static final String ORGANIZATION_PARAMETER = OrganizationParameterParser.ORGANIZATION_PARAMETER;
	public static final int MAX_ORGANIZATION_LENGTH = OrganizationParameterParser.MAX_ORGANIZATION_LENGTH;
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
		try {
			return OrganizationParameterParser.extractValues(values);
		}
		catch (OrganizationParameterParser.InvalidOrganizationParameterException ex) {
			throw new InvalidOrganizationParameterException(ex.getMessage());
		}
	}

	public static Optional<String> extractOrganization(@Nullable Map<String, Object> additionalParameters) {
		try {
			return OrganizationParameterParser.extractFromMap(additionalParameters);
		}
		catch (OrganizationParameterParser.InvalidOrganizationParameterException ex) {
			throw new InvalidOrganizationParameterException(ex.getMessage());
		}
	}

	public static OAuth2Error invalidRequestError(String description) {
		return new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST, description, RFC_6749_ERROR_URI);
	}

	public static OAuth2Error accessDeniedError(String description) {
		return new OAuth2Error(OAuth2ErrorCodes.ACCESS_DENIED, description, RFC_6749_ERROR_URI);
	}

	public static final class InvalidOrganizationParameterException
			extends OrganizationParameterParser.InvalidOrganizationParameterException {

		public InvalidOrganizationParameterException(String message) {
			super(message);
		}

	}

}
