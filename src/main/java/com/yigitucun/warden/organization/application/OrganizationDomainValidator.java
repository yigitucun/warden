package com.yigitucun.warden.organization.application;

import java.net.IDN;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Normalizes and validates organization domain names (ASCII/punycode) for DNS TXT verification
 * and email-domain discovery.
 */
public final class OrganizationDomainValidator {

	public static final int MAX_DOMAIN_LENGTH = 253;
	private static final int MAX_LABEL_LENGTH = 63;
	private static final Pattern LABEL_PATTERN = Pattern.compile("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$");
	private static final Pattern IPV4_PATTERN = Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){3}$");
	private static final Pattern ALL_DIGITS_PATTERN = Pattern.compile("^\\d+$");

	private OrganizationDomainValidator() {
	}

	public static String normalize(String rawDomain) {
		if (rawDomain == null || rawDomain.isBlank()) {
			throw new OrganizationValidationException("Domain must not be blank");
		}
		String trimmed = rawDomain.trim();
		if (containsWhitespace(trimmed)) {
			throw new OrganizationValidationException("Domain must not contain whitespace");
		}
		if (trimmed.contains("://")) {
			throw new OrganizationValidationException("Domain must not include a URL scheme");
		}
		if (trimmed.contains("/") || trimmed.contains("?") || trimmed.contains("#")) {
			throw new OrganizationValidationException("Domain must not include a path, query, or fragment");
		}
		if (trimmed.contains("@")) {
			throw new OrganizationValidationException("Domain must not include user info or '@'");
		}
		if (trimmed.contains("*")) {
			throw new OrganizationValidationException("Wildcard domains are not supported");
		}
		if (trimmed.contains(":") || trimmed.contains("[") || trimmed.contains("]")) {
			throw new OrganizationValidationException("IP addresses and ports are not allowed as domains");
		}

		// Strip a single trailing DNS root dot; reject repeated trailing dots.
		String withoutTrailingDot = trimmed.endsWith(".")
				? trimmed.substring(0, trimmed.length() - 1)
				: trimmed;
		if (withoutTrailingDot.isEmpty() || withoutTrailingDot.endsWith(".") || withoutTrailingDot.startsWith(".")) {
			throw new OrganizationValidationException("Domain format is invalid");
		}

		String ascii;
		try {
			ascii = IDN.toASCII(withoutTrailingDot, IDN.USE_STD3_ASCII_RULES);
		}
		catch (IllegalArgumentException ex) {
			throw new OrganizationValidationException("Domain contains invalid characters", ex);
		}

		String normalized = ascii.toLowerCase(Locale.ROOT);
		if (normalized.length() > MAX_DOMAIN_LENGTH) {
			throw new OrganizationValidationException("Domain must not exceed " + MAX_DOMAIN_LENGTH + " characters");
		}
		if ("localhost".equals(normalized) || normalized.endsWith(".localhost")) {
			throw new OrganizationValidationException("localhost is not allowed as an organization domain");
		}
		if (IPV4_PATTERN.matcher(normalized).matches()) {
			throw new OrganizationValidationException("IPv4 addresses are not allowed as domains");
		}

		String[] labels = normalized.split("\\.", -1);
		if (labels.length < 2) {
			throw new OrganizationValidationException("Domain must include at least two labels (e.g. example.com)");
		}
		for (String label : labels) {
			if (label.isEmpty() || label.length() > MAX_LABEL_LENGTH) {
				throw new OrganizationValidationException("Each domain label must be between 1 and " + MAX_LABEL_LENGTH + " characters");
			}
			if (!LABEL_PATTERN.matcher(label).matches()) {
				throw new OrganizationValidationException("Domain contains an invalid label");
			}
		}
		// Numeric-only TLDs are invalid per RFC 1123 and also reject non-canonical IPv4 forms (e.g. hex/octal/shortened).
		String tld = labels[labels.length - 1];
		if (ALL_DIGITS_PATTERN.matcher(tld).matches()) {
			throw new OrganizationValidationException("IP addresses are not allowed as domains");
		}
		return normalized;
	}

	public static Optional<String> extractDomainFromEmail(String email) {
		if (email == null || email.isBlank()) {
			return Optional.empty();
		}
		String trimmed = email.trim();
		int atIndex = trimmed.indexOf('@');
		if (atIndex <= 0 || atIndex != trimmed.lastIndexOf('@') || atIndex == trimmed.length() - 1) {
			return Optional.empty();
		}
		String candidateDomain = trimmed.substring(atIndex + 1);
		try {
			return Optional.of(normalize(candidateDomain));
		}
		catch (OrganizationValidationException ex) {
			return Optional.empty();
		}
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
