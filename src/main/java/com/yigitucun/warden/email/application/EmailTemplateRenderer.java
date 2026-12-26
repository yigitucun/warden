package com.yigitucun.warden.email.application;

import java.net.URI;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.email.domain.RealmEmailTemplate;
import com.yigitucun.warden.security.application.SafeRedirectValidator;
import org.springframework.web.util.HtmlUtils;

/**
 * Strict, SSTI-free single-pass {@code {{ variable }}} placeholder renderer and header/URL sanitizer.
 *
 * <p>Uses zero expression evaluation, zero scripting, and zero reflection. Only keys present in
 * {@link EmailTemplateKey#allowedVariableNames()} are substituted; unknown placeholders are stripped
 * to an empty string and substituted values are never re-parsed.
 */
public final class EmailTemplateRenderer {

	private static final Pattern MUSTACHE_TOKEN_PATTERN = Pattern.compile("\\{\\{([^{}]*)\\}\\}");
	private static final Pattern VALID_VAR_NAME_PATTERN = Pattern.compile("^[a-zA-Z0-9_.]+$");
	private static final Pattern DISPLAY_NAME_ADDRESS_PATTERN = Pattern.compile("^([^<>]+?)\\s*<([^<>\\s]+)>$");
	private static final Pattern MAILTO_ADDRESS_PATTERN = Pattern.compile("^[^\\s@?]+@[^\\s@.]+(?:\\.[^\\s@.]+)+$");

	private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]", "::1");
	private static final Set<String> URL_VARIABLES = Set.of("url", "login_url", "organization.branding.logo_url");
	private static final Set<String> SUPPORT_URL_VARIABLES = Set.of("support_url");

	private EmailTemplateRenderer() {
	}

	public static String renderHtml(EmailTemplateKey key, String templateHtml, Map<String, String> variables) {
		if (templateHtml == null || templateHtml.isEmpty()) {
			return "";
		}
		Set<String> allowed = key != null ? key.allowedVariableNames() : Set.of();
		Map<String, String> values = variables != null ? variables : Map.of();
		Matcher matcher = MUSTACHE_TOKEN_PATTERN.matcher(templateHtml);
		StringBuilder sb = new StringBuilder(templateHtml.length() + 64);
		while (matcher.find()) {
			String name = matcher.group(1).trim();
			String replacement = VALID_VAR_NAME_PATTERN.matcher(name).matches()
					? resolveValue(name, allowed, values)
					: "";
			String escaped = HtmlUtils.htmlEscape(replacement);
			matcher.appendReplacement(sb, Matcher.quoteReplacement(escaped));
		}
		matcher.appendTail(sb);
		return sb.toString();
	}

	public static String renderText(EmailTemplateKey key, String templateText, Map<String, String> variables) {
		if (templateText == null || templateText.isEmpty()) {
			return "";
		}
		Set<String> allowed = key != null ? key.allowedVariableNames() : Set.of();
		Map<String, String> values = variables != null ? variables : Map.of();
		Matcher matcher = MUSTACHE_TOKEN_PATTERN.matcher(templateText);
		StringBuilder sb = new StringBuilder(templateText.length() + 64);
		while (matcher.find()) {
			String name = matcher.group(1).trim();
			String replacement = VALID_VAR_NAME_PATTERN.matcher(name).matches()
					? stripNullBytes(resolveValue(name, allowed, values))
					: "";
			matcher.appendReplacement(sb, Matcher.quoteReplacement(replacement));
		}
		matcher.appendTail(sb);
		return sb.toString();
	}

	public static String renderHeader(EmailTemplateKey key, String templateHeader, Map<String, String> variables) {
		if (templateHeader == null || templateHeader.isEmpty()) {
			return "";
		}
		String rendered = renderText(key, templateHeader, variables);
		return sanitizeHeaderValue(rendered);
	}

	public static String sanitizeHeaderValue(String raw) {
		if (raw == null || raw.isEmpty()) {
			return "";
		}
		StringBuilder sb = new StringBuilder(raw.length());
		boolean lastWasSpace = false;
		for (int i = 0; i < raw.length(); i++) {
			char ch = raw.charAt(i);
			if (ch == '\r' || ch == '\n' || ch == '\0' || ch < 0x20 || ch == 0x7F) {
				if (!lastWasSpace && !sb.isEmpty()) {
					sb.append(' ');
					lastWasSpace = true;
				}
				continue;
			}
			sb.append(ch);
			lastWasSpace = (ch == ' ');
		}
		return sb.toString().trim();
	}

	public static String sanitizeUrlForEmail(String raw, boolean allowMailto) {
		if (raw == null || raw.isBlank()) {
			return "";
		}
		String trimmed = raw.trim();
		return isSafeEmailUrl(trimmed, allowMailto) ? trimmed : "";
	}

	public static boolean isSafeEmailUrl(String candidate, boolean allowMailto) {
		if (candidate == null || candidate.isBlank() || candidate.length() > 2048) {
			return false;
		}
		if (containsControlChars(candidate) || containsWhitespace(candidate) || candidate.contains("\\")) {
			return false;
		}
		if (candidate.startsWith("/")) {
			return SafeRedirectValidator.sanitizeRelativePath(candidate, null) != null;
		}
		URI uri;
		try {
			uri = URI.create(candidate);
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
		String scheme = uri.getScheme();
		if (scheme == null) {
			return false;
		}
		String lowerScheme = scheme.toLowerCase(Locale.ROOT);
		if (allowMailto && "mailto".equals(lowerScheme)) {
			String ssp = uri.getSchemeSpecificPart();
			if (ssp == null || ssp.isBlank()) {
				return false;
			}
			int queryIdx = ssp.indexOf('?');
			String address = queryIdx >= 0 ? ssp.substring(0, queryIdx) : ssp;
			return MAILTO_ADDRESS_PATTERN.matcher(address).matches();
		}
		if (uri.getRawUserInfo() != null) {
			return false;
		}
		String host = uri.getHost();
		if (host == null || host.isBlank()) {
			return false;
		}
		if ("https".equals(lowerScheme)) {
			return true;
		}
		return "http".equals(lowerScheme) && LOOPBACK_HOSTS.contains(host.toLowerCase(Locale.ROOT));
	}

	public static String validateRedirectUrl(String rawRedirectUrl, Set<String> allowedOrigins) {
		if (rawRedirectUrl == null || rawRedirectUrl.isBlank()) {
			return null;
		}
		String trimmed = rawRedirectUrl.trim();
		if (trimmed.length() > RealmEmailTemplate.MAX_REDIRECT_URL_LENGTH) {
			throw new IllegalArgumentException(
					"Redirect URL must not exceed " + RealmEmailTemplate.MAX_REDIRECT_URL_LENGTH + " characters");
		}
		if (containsControlChars(trimmed) || containsWhitespace(trimmed) || trimmed.contains("\\")) {
			throw new IllegalArgumentException("Redirect URL contains invalid characters");
		}
		if (trimmed.startsWith("/")) {
			String safeRelative = SafeRedirectValidator.sanitizeRelativePath(trimmed, null);
			if (safeRelative == null) {
				throw new IllegalArgumentException("Redirect URL must be a valid relative path or allowed origin URL");
			}
			return safeRelative;
		}
		URI uri;
		try {
			uri = URI.create(trimmed);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException("Redirect URL is not a valid URL");
		}
		if (uri.getRawUserInfo() != null || uri.getRawFragment() != null) {
			throw new IllegalArgumentException("Redirect URL must not contain user info or fragments");
		}
		String scheme = uri.getScheme();
		String host = uri.getHost();
		if (scheme == null || host == null || host.isBlank()) {
			throw new IllegalArgumentException("Redirect URL must use https://, local http://, or a relative path");
		}
		String lowerScheme = scheme.toLowerCase(Locale.ROOT);
		String lowerHost = host.toLowerCase(Locale.ROOT);
		boolean allowedScheme = "https".equals(lowerScheme)
				|| ("http".equals(lowerScheme) && LOOPBACK_HOSTS.contains(lowerHost));
		if (!allowedScheme) {
			throw new IllegalArgumentException("Redirect URL must use https://, loopback http://, or a relative path");
		}
		String origin = normalizeOrigin(uri);
		if (origin == null || allowedOrigins == null || !allowedOrigins.contains(origin)) {
			throw new IllegalArgumentException(
					"Redirect URL origin is not allowed for this realm; use a relative path or a registered client origin");
		}
		return trimmed;
	}

	public static String normalizeOrigin(String rawUrl) {
		if (rawUrl == null || rawUrl.isBlank()) {
			return null;
		}
		try {
			return normalizeOrigin(URI.create(rawUrl.trim()));
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
	}

	public static String normalizeOrigin(URI uri) {
		if (uri == null) {
			return null;
		}
		String scheme = uri.getScheme();
		String host = uri.getHost();
		if (scheme == null || host == null || host.isBlank()) {
			return null;
		}
		String lowerScheme = scheme.toLowerCase(Locale.ROOT);
		if (!"https".equals(lowerScheme) && !"http".equals(lowerScheme)) {
			return null;
		}
		String lowerHost = host.toLowerCase(Locale.ROOT);
		int port = uri.getPort();
		boolean omitPort = port < 0
				|| ("http".equals(lowerScheme) && port == 80)
				|| ("https".equals(lowerScheme) && port == 443);
		return omitPort
				? lowerScheme + "://" + lowerHost
				: lowerScheme + "://" + lowerHost + ":" + port;
	}

	public static String validateFromTemplate(EmailTemplateKey key, String rawFrom) {
		if (rawFrom == null || rawFrom.isBlank()) {
			return "";
		}
		String trimmed = rawFrom.trim();
		if (trimmed.length() > RealmEmailTemplate.MAX_FROM_LENGTH) {
			throw new IllegalArgumentException(
					"From address must not exceed " + RealmEmailTemplate.MAX_FROM_LENGTH + " characters");
		}
		if (containsHeaderControlChars(trimmed)) {
			throw new IllegalArgumentException("From address must not contain line breaks or control characters");
		}
		String previewResolved = renderHeader(key, trimmed, Map.of(
				"realm.name", "Warden Realm",
				"support_email", "support@example.com",
				"application.name", "Application",
				"application.client_id", "app-client",
				"user.email", "user@example.com",
				"user.username", "user",
				"user.name", "User Name",
				"user.given_name", "User",
				"user.family_name", "Name"
		));
		if (previewResolved.isEmpty() || parseFromHeader(previewResolved) == null) {
			throw new IllegalArgumentException("From address must be a valid email or 'Display Name <email@domain>'");
		}
		return trimmed;
	}

	public static String validateSubjectTemplate(String rawSubject) {
		if (rawSubject == null || rawSubject.isBlank()) {
			throw new IllegalArgumentException("Subject is required");
		}
		String trimmed = rawSubject.trim();
		if (trimmed.length() > RealmEmailTemplate.MAX_SUBJECT_LENGTH) {
			throw new IllegalArgumentException(
					"Subject must not exceed " + RealmEmailTemplate.MAX_SUBJECT_LENGTH + " characters");
		}
		if (containsHeaderControlChars(trimmed)) {
			throw new IllegalArgumentException("Subject must not contain line breaks or control characters");
		}
		return trimmed;
	}

	public static ParsedFromAddress parseFromHeader(String raw) {
		if (raw == null || raw.isBlank()) {
			return null;
		}
		String sanitized = sanitizeHeaderValue(raw);
		if (sanitized.isEmpty()) {
			return null;
		}
		Matcher displayMatcher = DISPLAY_NAME_ADDRESS_PATTERN.matcher(sanitized);
		if (displayMatcher.matches()) {
			String displayName = sanitizeHeaderValue(displayMatcher.group(1));
			String address = displayMatcher.group(2).trim();
			if (!RealmSmtpService.isValidEmail(address)) {
				return null;
			}
			return new ParsedFromAddress(address, displayName.isEmpty() ? null : displayName);
		}
		if (RealmSmtpService.isValidEmail(sanitized)) {
			return new ParsedFromAddress(sanitized, null);
		}
		return null;
	}

	public static boolean containsHeaderControlChars(String value) {
		if (value == null) {
			return false;
		}
		for (int i = 0; i < value.length(); i++) {
			char ch = value.charAt(i);
			if (ch == '\r' || ch == '\n' || ch == '\0' || ch < 0x20 || ch == 0x7F) {
				return true;
			}
		}
		return false;
	}

	private static String resolveValue(String name, Set<String> allowed, Map<String, String> values) {
		if (!allowed.contains(name)) {
			return "";
		}
		String value = values.get(name);
		if (value == null || value.isEmpty()) {
			return "";
		}
		if (URL_VARIABLES.contains(name)) {
			return sanitizeUrlForEmail(value, false);
		}
		if (SUPPORT_URL_VARIABLES.contains(name)) {
			return sanitizeUrlForEmail(value, true);
		}
		return value;
	}

	private static String stripNullBytes(String value) {
		if (value.indexOf('\0') < 0) {
			return value;
		}
		return value.replace("\0", "");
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

	public record ParsedFromAddress(String address, String displayName) {
	}

}
