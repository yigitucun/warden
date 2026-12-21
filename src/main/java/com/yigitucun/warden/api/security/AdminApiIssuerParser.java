package com.yigitucun.warden.api.security;

import java.net.URI;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Strictly parses Warden issuer URIs locally (e.g. {@code https://auth.example.com/realms/master})
 * without ever performing outbound network calls.
 */
public final class AdminApiIssuerParser {

	private static final Pattern REALM_ISSUER_PATH_PATTERN =
			Pattern.compile("^(?:/.+)?/realms/([a-z0-9]+(?:-[a-z0-9]+)*)$");

	private AdminApiIssuerParser() {
	}

	public static Optional<String> extractRealmSlug(String issuer) {
		if (issuer == null || issuer.isBlank()) {
			return Optional.empty();
		}
		URI uri;
		try {
			uri = URI.create(issuer.trim());
		}
		catch (IllegalArgumentException ex) {
			return Optional.empty();
		}
		String scheme = uri.getScheme();
		if (scheme == null || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
			return Optional.empty();
		}
		if (uri.getHost() == null || uri.getHost().isBlank()) {
			return Optional.empty();
		}
		if (uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) {
			return Optional.empty();
		}
		String rawPath = uri.getRawPath();
		if (rawPath == null || rawPath.isBlank()) {
			return Optional.empty();
		}
		Matcher matcher = REALM_ISSUER_PATH_PATTERN.matcher(rawPath);
		if (!matcher.matches()) {
			return Optional.empty();
		}
		return Optional.of(matcher.group(1));
	}

}
