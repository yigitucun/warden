package com.yigitucun.warden.oauth2.infrastructure;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.resourceserver.application.InvalidResourceTargetException;
import com.yigitucun.warden.resourceserver.domain.ResourceServer;
import org.jspecify.annotations.Nullable;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

public final class ResourceIndicatorSupport {

	public static final String RESOURCE_PARAMETER = "resource";
	public static final String INVALID_TARGET_ERROR_CODE = "invalid_target";
	public static final String RFC_8707_ERROR_URI = "https://datatracker.ietf.org/doc/html/rfc8707#section-2";

	public static final Set<String> OIDC_SCOPES = Set.of(
			OidcScopes.OPENID,
			OidcScopes.PROFILE,
			OidcScopes.EMAIL,
			OidcScopes.ADDRESS,
			OidcScopes.PHONE,
			"offline_access",
			AuthorizationServerConfiguration.GROUPS_SCOPE
	);

	private ResourceIndicatorSupport() {
	}

	public static List<String> extractResources(@Nullable Map<String, Object> additionalParameters) {
		if (additionalParameters == null || !additionalParameters.containsKey(RESOURCE_PARAMETER)) {
			return List.of();
		}
		Object raw = additionalParameters.get(RESOURCE_PARAMETER);
		if (raw == null) {
			return List.of();
		}

		Set<String> deduplicated = new LinkedHashSet<>();
		if (raw instanceof String single) {
			deduplicated.add(validateRawResourceValue(single));
		}
		else if (raw instanceof String[] array) {
			for (String item : array) {
				deduplicated.add(validateRawResourceValue(item));
			}
		}
		else if (raw instanceof Collection<?> collection) {
			for (Object item : collection) {
				if (!(item instanceof String str)) {
					throw new InvalidResourceTargetException("Malformed resource parameter");
				}
				deduplicated.add(validateRawResourceValue(str));
			}
		}
		else {
			throw new InvalidResourceTargetException("Malformed resource parameter");
		}
		return Collections.unmodifiableList(List.copyOf(deduplicated));
	}

	public static boolean validateScopes(
			@Nullable Set<String> requestedScopes,
			Set<String> registeredClientScopes,
			Set<String> allowedApiScopes,
			boolean allowOidcScopes
	) {
		if (requestedScopes == null || requestedScopes.isEmpty()) {
			return true;
		}
		for (String scope : requestedScopes) {
			if (scope == null || scope.isBlank()) {
				return false;
			}
			if (allowOidcScopes && OIDC_SCOPES.contains(scope)) {
				if (!registeredClientScopes.contains(scope)) {
					return false;
				}
			}
			else if (!allowedApiScopes.contains(scope)) {
				return false;
			}
		}
		return true;
	}

	public static OAuth2Error invalidTargetError(String description) {
		return new OAuth2Error(INVALID_TARGET_ERROR_CODE, description, RFC_8707_ERROR_URI);
	}

	public static UUID requireRealmId() {
		return RealmContext.currentOptional()
				.map(realm -> realm.id())
				.orElseThrow(() -> new InvalidResourceTargetException("Realm context is missing"));
	}

	public static UUID parseClientUuid(RegisteredClient registeredClient) {
		try {
			return UUID.fromString(registeredClient.getId());
		}
		catch (IllegalArgumentException ex) {
			throw new InvalidResourceTargetException("Invalid registered client identifier");
		}
	}

	private static String validateRawResourceValue(@Nullable String raw) {
		if (raw == null || raw.isBlank()) {
			throw new InvalidResourceTargetException("Resource parameter must not be blank");
		}
		String trimmed = raw.trim();
		if (trimmed.length() > ResourceServer.MAX_IDENTIFIER_LENGTH) {
			throw new InvalidResourceTargetException("Resource parameter exceeds maximum length");
		}
		for (int i = 0; i < trimmed.length(); i++) {
			char ch = trimmed.charAt(i);
			if (ch <= 0x20 || ch == 0x7F || ch == '#' || Character.isWhitespace(ch)) {
				throw new InvalidResourceTargetException("Malformed resource parameter");
			}
		}
		return trimmed;
	}

}
