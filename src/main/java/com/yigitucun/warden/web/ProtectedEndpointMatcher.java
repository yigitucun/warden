package com.yigitucun.warden.web;

import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;

/**
 * Canonical path normalizer and matcher shared between {@code RateLimitingFilter}
 * and {@code IpBlockEnforcementFilter} so rate limiting and IP block enforcement
 * protect the exact same authentication, self-service, OAuth2, Admin API, and SCIM endpoints.
 */
public final class ProtectedEndpointMatcher {

	public static final String MASTER_REALM_SLUG = "master";
	private static final String REALMS_PREFIX = "/realms/";
	private static final String ADMIN_API_PREFIX = "/api/v1";
	private static final String ADMIN_API_REALMS_PREFIX = "/api/v1/realms/";
	private static final String SCIM_V2_SEGMENT = "/scim/v2";
	private static final String SCIM_V2_PREFIX = "/scim/v2/";

	private ProtectedEndpointMatcher() {
	}

	public static String extractNormalizedPath(HttpServletRequest request) {
		String uri = request.getRequestURI();
		if (uri == null || uri.isEmpty()) {
			return "/";
		}
		String contextPath = request.getContextPath();
		String raw = (contextPath != null && !contextPath.isEmpty() && uri.startsWith(contextPath))
				? uri.substring(contextPath.length())
				: uri;
		return normalizePath(raw);
	}

	public static String normalizePath(String rawPath) {
		if (rawPath == null || rawPath.isEmpty()) {
			return "/";
		}
		StringBuilder sb = new StringBuilder(rawPath.length());
		boolean inMatrixParam = false;
		boolean lastWasSlash = false;
		for (int i = 0; i < rawPath.length(); i++) {
			char c = rawPath.charAt(i);
			if (c == '/') {
				inMatrixParam = false;
				if (!lastWasSlash) {
					sb.append('/');
					lastWasSlash = true;
				}
			}
			else if (c == ';') {
				inMatrixParam = true;
			}
			else if (!inMatrixParam) {
				sb.append(c);
				lastWasSlash = false;
			}
		}
		if (sb.isEmpty()) {
			return "/";
		}
		if (sb.length() > 1 && sb.charAt(sb.length() - 1) == '/') {
			sb.setLength(sb.length() - 1);
		}
		return sb.charAt(0) == '/' ? sb.toString() : "/" + sb;
	}

	public static boolean isAdminApiPath(String normalizedPath) {
		return ADMIN_API_PREFIX.equals(normalizedPath) || normalizedPath.startsWith(ADMIN_API_PREFIX + "/");
	}

	public static String resolveAdminApiRealmSlug(String normalizedPath) {
		if (normalizedPath.startsWith(ADMIN_API_REALMS_PREFIX)) {
			String remainder = normalizedPath.substring(ADMIN_API_REALMS_PREFIX.length());
			int slashIndex = remainder.indexOf('/');
			String slug = slashIndex >= 0 ? remainder.substring(0, slashIndex) : remainder;
			if (!slug.isBlank()) {
				return slug;
			}
		}
		return MASTER_REALM_SLUG;
	}

	public static boolean isScimPath(String normalizedPath) {
		String subPath = extractRealmSubPath(normalizedPath);
		return subPath != null && (SCIM_V2_SEGMENT.equals(subPath) || subPath.startsWith(SCIM_V2_PREFIX));
	}

	public static @Nullable String extractScimRealmSlug(String normalizedPath) {
		return isScimPath(normalizedPath) ? extractRealmSlug(normalizedPath) : null;
	}

	public static @Nullable String extractRealmSlug(String normalizedPath) {
		if (normalizedPath == null || !normalizedPath.startsWith(REALMS_PREFIX)) {
			return null;
		}
		String remainder = normalizedPath.substring(REALMS_PREFIX.length());
		int slashIndex = remainder.indexOf('/');
		return slashIndex > 0 ? remainder.substring(0, slashIndex) : null;
	}

	public static @Nullable String extractRealmSubPath(String normalizedPath) {
		if (normalizedPath == null || !normalizedPath.startsWith(REALMS_PREFIX)) {
			return null;
		}
		String remainder = normalizedPath.substring(REALMS_PREFIX.length());
		int slashIndex = remainder.indexOf('/');
		return slashIndex > 0 ? remainder.substring(slashIndex) : null;
	}

	public static boolean isProtectedAuthPostSubPath(@Nullable String subPath) {
		if (subPath == null) {
			return false;
		}
		return switch (subPath) {
			case "/login",
					"/login/discover",
					"/login/discover/reset",
					"/login/email",
					"/login/email/verify",
					"/login/email/resend",
					"/login/magic",
					"/login/mfa",
					"/login/mfa/email/send",
					"/login/mfa/webauthn/options",
					"/login/mfa/webauthn/verify",
					"/login/passkey/options",
					"/login/passkey/verify",
					"/login/organization",
					"/register",
					"/waitlist",
					"/verify-email/code",
					"/resend-verification",
					"/invitations/accept",
					"/forgot-password",
					"/reset-password",
					"/oauth2/device_verification" -> true;
			default -> false;
		};
	}

	public static boolean isOAuth2TokenPostSubPath(@Nullable String subPath) {
		if (subPath == null) {
			return false;
		}
		return switch (subPath) {
			case "/oauth2/token",
					"/oauth2/introspect",
					"/oauth2/revoke",
					"/oauth2/device_authorization" -> true;
			default -> false;
		};
	}

	public static boolean isOAuth2InteractivePostSubPath(@Nullable String subPath) {
		if (subPath == null) {
			return false;
		}
		return "/oauth2/authorize".equals(subPath) || "/oauth2/callback-confirmation".equals(subPath);
	}

	public static boolean isOAuth2InteractiveGetSubPath(@Nullable String subPath) {
		if (subPath == null) {
			return false;
		}
		return "/oauth2/authorize".equals(subPath) || "/oauth2/device_verification".equals(subPath);
	}

}
