package com.yigitucun.warden.organization.application;

import java.net.URI;
import java.util.Locale;

import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.organization.domain.Organization;
import org.springframework.stereotype.Component;

@Component
public class OrganizationBrandingValidator {

	public static String normalizeLogoUrl(String rawUrl) {
		String normalized = trimToNull(rawUrl);
		if (normalized == null) {
			return null;
		}
		if (normalized.length() > Organization.MAX_LOGO_URL_LENGTH) {
			throw new OrganizationValidationException(
					"Logo URL must not exceed " + Organization.MAX_LOGO_URL_LENGTH + " characters");
		}
		for (int i = 0; i < normalized.length(); i++) {
			char ch = normalized.charAt(i);
			if (ch < 0x20 || ch == 0x7F || Character.isWhitespace(ch) || ch == '\\') {
				throw new OrganizationValidationException("Logo URL contains invalid characters");
			}
		}
		if (normalized.startsWith("/")) {
			if (normalized.startsWith("//")) {
				throw new OrganizationValidationException("Logo URL must not be a protocol-relative URL");
			}
			parseStrictUri(normalized);
			return normalized;
		}
		URI uri = parseStrictUri(normalized);
		String scheme = uri.getScheme();
		if (scheme == null || !scheme.equalsIgnoreCase("https")) {
			throw new OrganizationValidationException("Logo URL must use https:// or be a relative path starting with /");
		}
		if (uri.getHost() == null || uri.getHost().isBlank()) {
			throw new OrganizationValidationException("Logo URL must include a valid host");
		}
		if (uri.getRawUserInfo() != null) {
			throw new OrganizationValidationException("Logo URL must not contain user info");
		}
		return normalized;
	}

	public static String normalizeHexColor(String rawColor, String fieldName) {
		String normalized = trimToNull(rawColor);
		if (normalized == null) {
			return null;
		}
		if (!isValidHexColor(normalized)) {
			throw new OrganizationValidationException(
					fieldName + " must be a valid 6-digit hex color (#RRGGBB)");
		}
		return normalized.toLowerCase(Locale.ROOT);
	}

	public static boolean isValidHexColor(String value) {
		return value != null && RealmBranding.HEX_COLOR_PATTERN.matcher(value).matches();
	}

	public String renderCss(Organization organization) {
		if (organization == null) {
			return "";
		}
		StringBuilder props = new StringBuilder();
		if (isValidHexColor(organization.primaryColor())) {
			String primary = organization.primaryColor().toLowerCase(Locale.ROOT);
			props.append("  --primary: ").append(primary).append(";\n");
			props.append("  --primary-foreground: ")
					.append(RealmBranding.computePrimaryForeground(primary))
					.append(";\n");
		}
		if (isValidHexColor(organization.pageBackgroundColor())) {
			props.append("  --background: ")
					.append(organization.pageBackgroundColor().toLowerCase(Locale.ROOT))
					.append(";\n");
		}
		if (props.isEmpty()) {
			return "";
		}
		return ":root:not(.dark) {\n" + props + "}\n\n.dark {\n" + props + "}\n";
	}

	private static URI parseStrictUri(String value) {
		try {
			return URI.create(value);
		}
		catch (IllegalArgumentException ex) {
			throw new OrganizationValidationException("Logo URL is not a valid URL", ex);
		}
	}

	private static String trimToNull(String value) {
		if (value == null) {
			return null;
		}
		String trimmed = value.trim();
		return trimmed.isEmpty() ? null : trimmed;
	}

}
