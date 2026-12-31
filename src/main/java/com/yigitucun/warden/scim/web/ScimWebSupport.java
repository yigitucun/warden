package com.yigitucun.warden.scim.web;

import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import com.yigitucun.warden.scim.domain.ScimException;
import com.yigitucun.warden.scim.domain.ScimPrincipal;
import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;

final class ScimWebSupport {

	private ScimWebSupport() {
	}

	static ScimPrincipal requirePrincipal(@Nullable Authentication authentication) {
		if (authentication == null || !authentication.isAuthenticated()
				|| !(authentication.getPrincipal() instanceof ScimPrincipal principal)) {
			throw ScimException.unauthorized("Authentication is required to access this SCIM resource.");
		}
		return principal;
	}

	/**
	 * Parses RFC 7644 {@code excludedAttributes} query parameters (comma-separated and/or repeated),
	 * normalizing case and stripping an optional core schema URN prefix.
	 */
	static Set<String> parseExcludedAttributes(@Nullable List<String> rawParams, String coreSchemaUrn) {
		if (rawParams == null || rawParams.isEmpty()) {
			return Set.of();
		}
		String urnPrefix = coreSchemaUrn.toLowerCase(Locale.ROOT) + ":";
		Set<String> excluded = new HashSet<>();
		for (String rawParam : rawParams) {
			if (rawParam == null || rawParam.isBlank()) {
				continue;
			}
			String[] parts = rawParam.split(",");
			for (String part : parts) {
				String normalized = part.trim().toLowerCase(Locale.ROOT);
				if (normalized.isEmpty()) {
					continue;
				}
				if (normalized.startsWith(urnPrefix)) {
					normalized = normalized.substring(urnPrefix.length());
				}
				if (!normalized.isEmpty()) {
					excluded.add(normalized);
				}
			}
		}
		return Set.copyOf(excluded);
	}

}
