package com.yigitucun.warden.security.application;

import java.net.URI;

import org.jspecify.annotations.Nullable;

/**
 * Validates and normalizes post-login redirect targets to prevent open redirects and CRLF injection.
 *
 * <p>By default only single-leading-slash relative paths (no {@code //}, {@code /\}, backslashes,
 * control characters, or URI schemes) are permitted. External {@code http(s)} redirects are only
 * accepted when explicitly flagged as already validated against a realm allowlist (such as
 * {@link com.yigitucun.warden.forwardauth.application.RealmForwardAuthService}).
 */
public final class SafeRedirectValidator {

	private static final int MAX_REDIRECT_LENGTH = 2048;
	private static final String DEFAULT_FALLBACK = "/";

	private SafeRedirectValidator() {
	}

	/**
	 * Validates that {@code candidate} is a safe same-origin relative path (starts with a single
	 * {@code /}, contains no {@code //}, backslashes, control characters, or URI scheme/authority).
	 * Returns {@code fallback} when {@code candidate} is invalid.
	 */
	public static @Nullable String sanitizeRelativePath(@Nullable String candidate, @Nullable String fallback) {
		if (!isValidRelativePath(candidate)) {
			return fallback;
		}
		return candidate;
	}

	/**
	 * Extracts a safe relative path (and optional query string) from a Spring Security
	 * {@code SavedRequest} URL, discarding any scheme or host header so caller-controlled
	 * {@code Host} / {@code X-Forwarded-Host} headers can never trigger an open redirect.
	 *
	 * <p>Also filters out background/browser-noise paths ({@code /.well-known/**},
	 * {@code /favicon.ico}, {@code /robots.txt}, {@code /error}, {@code /error/**}).
	 */
	public static @Nullable String extractSafeRelativePathFromSavedRequest(
			@Nullable String savedRedirectUrl,
			@Nullable String contextPath
	) {
		if (savedRedirectUrl == null || savedRedirectUrl.isBlank()
				|| savedRedirectUrl.length() > MAX_REDIRECT_LENGTH
				|| containsControlChars(savedRedirectUrl)
				|| savedRedirectUrl.contains("\\")
				|| savedRedirectUrl.startsWith("//")) {
			return null;
		}

		URI uri;
		try {
			uri = URI.create(savedRedirectUrl);
		}
		catch (IllegalArgumentException ex) {
			return null;
		}

		String scheme = uri.getScheme();
		if (scheme != null && !"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme)) {
			return null;
		}
		if (scheme == null && uri.getRawAuthority() != null) {
			return null;
		}

		String rawPath = uri.getRawPath();
		if (rawPath == null || !rawPath.startsWith("/") || rawPath.startsWith("//")) {
			return null;
		}

		String normalizedPath = rawPath;
		if (contextPath != null && !contextPath.isEmpty() && normalizedPath.startsWith(contextPath)) {
			normalizedPath = normalizedPath.substring(contextPath.length());
		}
		if (isIgnoredSavedRequestPath(normalizedPath)) {
			return null;
		}

		String relativeTarget = uri.getRawQuery() != null
				? rawPath + "?" + uri.getRawQuery()
				: rawPath;
		return sanitizeRelativePath(relativeTarget, null);
	}

	/**
	 * Resolves a safe post-login redirect target. Relative paths are always validated strictly;
	 * external {@code http(s)} URLs are permitted only when {@code allowValidatedExternalUrl} is
	 * {@code true} (indicating the URL was already validated against an explicit allowlist).
	 */
	public static String resolvePostLoginRedirect(
			@Nullable String targetUrl,
			boolean allowValidatedExternalUrl,
			@Nullable String fallback
	) {
		String safeFallback = sanitizeRelativePath(fallback, DEFAULT_FALLBACK);
		if (safeFallback == null) {
			safeFallback = DEFAULT_FALLBACK;
		}

		String safeRelative = sanitizeRelativePath(targetUrl, null);
		if (safeRelative != null) {
			return safeRelative;
		}

		if (allowValidatedExternalUrl && isWellFormedExternalHttpUrl(targetUrl)) {
			return targetUrl;
		}
		return safeFallback;
	}

	private static boolean isValidRelativePath(@Nullable String candidate) {
		if (candidate == null || candidate.isBlank() || candidate.length() > MAX_REDIRECT_LENGTH) {
			return false;
		}
		if (containsControlChars(candidate) || candidate.contains("\\")) {
			return false;
		}
		if (!candidate.startsWith("/") || candidate.startsWith("//")) {
			return false;
		}
		URI uri;
		try {
			uri = URI.create(candidate);
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
		return uri.getScheme() == null
				&& uri.getRawAuthority() == null
				&& uri.getHost() == null;
	}

	private static boolean isWellFormedExternalHttpUrl(@Nullable String candidate) {
		if (candidate == null || candidate.isBlank() || candidate.length() > MAX_REDIRECT_LENGTH) {
			return false;
		}
		if (containsControlChars(candidate) || containsWhitespace(candidate) || candidate.contains("\\")) {
			return false;
		}
		URI uri;
		try {
			uri = URI.create(candidate);
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
		String scheme = uri.getScheme();
		if (scheme == null || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
			return false;
		}
		if (uri.getHost() == null || uri.getHost().isBlank()) {
			return false;
		}
		if (uri.getRawUserInfo() != null || uri.getRawFragment() != null) {
			return false;
		}
		String rawPath = uri.getRawPath();
		return rawPath == null || rawPath.isEmpty() || (rawPath.startsWith("/") && !rawPath.startsWith("//"));
	}

	private static boolean isIgnoredSavedRequestPath(String path) {
		return path.startsWith("/.well-known/")
				|| "/favicon.ico".equals(path)
				|| "/robots.txt".equals(path)
				|| "/error".equals(path)
				|| path.startsWith("/error/");
	}

	private static boolean containsControlChars(String value) {
		for (int i = 0; i < value.length(); i++) {
			char ch = value.charAt(i);
			if (ch < 0x20 || ch == 0x7F) {
				return true;
			}
		}
		return false;
	}

	private static boolean containsWhitespace(String value) {
		for (int i = 0; i < value.length(); i++) {
			if (Character.isWhitespace(value.charAt(i))) {
				return true;
			}
		}
		return false;
	}

}
