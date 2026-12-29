package com.yigitucun.warden.accesscontrol.application;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Deterministic normalization and matching helpers for email and domain access rules.
 *
 * <p>All emails and domains are trimmed, lowercased, and have trailing root DNS dots stripped
 * (e.g. {@code Alice+Tag@Sub.Example.COM.} normalizes to {@code alice+tag@sub.example.com}).
 */
public final class EmailIdentifierNormalizer {

	private static final int MAX_EMAIL_LENGTH = 254;
	private static final int MAX_DOMAIN_LENGTH = 253;
	private static final Pattern LOCAL_PART_PATTERN = Pattern.compile("^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$");
	private static final Pattern DOMAIN_PATTERN = Pattern.compile(
			"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
	);

	private EmailIdentifierNormalizer() {
	}

	public static String normalizeEmail(String raw) {
		if (raw == null) {
			throw new IllegalArgumentException("Email must not be null");
		}
		String trimmed = raw.trim().toLowerCase(Locale.ROOT);
		if (trimmed.isEmpty()) {
			throw new IllegalArgumentException("Email must not be blank");
		}
		int atIndex = trimmed.indexOf('@');
		if (atIndex <= 0 || atIndex != trimmed.lastIndexOf('@') || atIndex == trimmed.length() - 1) {
			throw new IllegalArgumentException("Invalid email address");
		}
		String localPart = trimmed.substring(0, atIndex);
		String domainPart = stripTrailingDots(trimmed.substring(atIndex + 1));
		if (localPart.startsWith(".") || localPart.endsWith(".") || localPart.contains("..")
				|| !LOCAL_PART_PATTERN.matcher(localPart).matches()) {
			throw new IllegalArgumentException("Invalid email address");
		}
		if (!DOMAIN_PATTERN.matcher(domainPart).matches()) {
			throw new IllegalArgumentException("Invalid email address");
		}
		String normalized = localPart + "@" + domainPart;
		if (normalized.length() > MAX_EMAIL_LENGTH) {
			throw new IllegalArgumentException("Email address is too long");
		}
		return normalized;
	}

	public static String normalizeEmailLenient(String raw) {
		if (raw == null) {
			return null;
		}
		String trimmed = raw.trim().toLowerCase(Locale.ROOT);
		if (trimmed.isEmpty()) {
			return null;
		}
		int atIndex = trimmed.indexOf('@');
		if (atIndex <= 0 || atIndex != trimmed.lastIndexOf('@') || atIndex == trimmed.length() - 1) {
			return trimmed;
		}
		String localPart = trimmed.substring(0, atIndex);
		String domainPart = stripTrailingDots(trimmed.substring(atIndex + 1));
		return localPart + "@" + domainPart;
	}

	public static String normalizeDomain(String raw) {
		if (raw == null) {
			throw new IllegalArgumentException("Domain must not be null");
		}
		String trimmed = raw.trim().toLowerCase(Locale.ROOT);
		if (trimmed.isEmpty()) {
			throw new IllegalArgumentException("Domain must not be blank");
		}
		if (trimmed.startsWith("@")) {
			trimmed = trimmed.substring(1);
		}
		String domain = stripTrailingDots(trimmed);
		if (domain.length() > MAX_DOMAIN_LENGTH || !DOMAIN_PATTERN.matcher(domain).matches()) {
			throw new IllegalArgumentException("Invalid domain name");
		}
		return domain;
	}

	public static String extractDomain(String normalizedEmail) {
		if (normalizedEmail == null) {
			return null;
		}
		int atIndex = normalizedEmail.lastIndexOf('@');
		if (atIndex < 0 || atIndex == normalizedEmail.length() - 1) {
			return null;
		}
		return stripTrailingDots(normalizedEmail.substring(atIndex + 1).trim().toLowerCase(Locale.ROOT));
	}

	public static boolean domainMatches(String candidateDomain, String ruleDomain) {
		if (candidateDomain == null || ruleDomain == null || candidateDomain.isEmpty() || ruleDomain.isEmpty()) {
			return false;
		}
		String candidate = stripTrailingDots(candidateDomain.trim().toLowerCase(Locale.ROOT));
		String rule = stripTrailingDots(ruleDomain.trim().toLowerCase(Locale.ROOT));
		return candidate.equals(rule) || candidate.endsWith("." + rule);
	}

	public static boolean hasSubaddress(String email) {
		if (email == null) {
			return false;
		}
		String trimmed = email.trim();
		int atIndex = trimmed.indexOf('@');
		if (atIndex <= 0) {
			return false;
		}
		String localPart = trimmed.substring(0, atIndex);
		return localPart.indexOf('+') >= 0;
	}

	static String stripTrailingDots(String value) {
		int end = value.length();
		while (end > 0 && value.charAt(end - 1) == '.') {
			end--;
		}
		return end == value.length() ? value : value.substring(0, end);
	}

}
