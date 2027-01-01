package com.yigitucun.warden.branding.domain;

import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import org.jspecify.annotations.Nullable;

public record RealmBranding(
		UUID realmId,
		String displayName,
		String logoUrl,
		String logoDarkUrl,
		String faviconUrl,
		String primaryColorLight,
		String primaryColorDark,
		String pageBgLight,
		String pageBgDark,
		String cardBgLight,
		String cardBgDark,
		String borderRadius,
		String supportUrl,
		String privacyUrl,
		String termsUrl,
		String footerText,
		BrandingThemeConfig themeConfig,
		BrandingTextOverrides textOverrides,
		Instant updatedAt
) {

	public static final int MAX_DISPLAY_NAME_LENGTH = 120;
	public static final int MAX_FOOTER_TEXT_LENGTH = 200;
	public static final int MAX_URL_LENGTH = 2048;

	public static final Pattern HEX_COLOR_PATTERN = Pattern.compile("^#[0-9a-fA-F]{6}$");

	public static final String FOREGROUND_LIGHT = "#ffffff";
	public static final String FOREGROUND_DARK = "#0a0a0a";

	private static final double LUMINANCE_WHITE = 1.0;
	private static final double LUMINANCE_DARK = relativeLuminance(FOREGROUND_DARK);

	public static final Map<String, String> BORDER_RADIUS_CSS_VALUES = Map.of(
			"sharp", "0px",
			"sm", "0.25rem",
			"md", "0.625rem",
			"lg", "0.75rem",
			"xl", "1rem"
	);

	public static final Set<String> ALLOWED_BORDER_RADII = BORDER_RADIUS_CSS_VALUES.keySet();

	public RealmBranding {
		themeConfig = themeConfig == null ? BrandingThemeConfig.empty() : themeConfig;
		textOverrides = textOverrides == null ? BrandingTextOverrides.empty() : textOverrides;
	}

	public RealmBranding(
			UUID realmId,
			String displayName,
			String logoUrl,
			String logoDarkUrl,
			String faviconUrl,
			String primaryColorLight,
			String primaryColorDark,
			String pageBgLight,
			String pageBgDark,
			String cardBgLight,
			String cardBgDark,
			String borderRadius,
			String supportUrl,
			String privacyUrl,
			String termsUrl,
			String footerText,
			Instant updatedAt
	) {
		this(
				realmId,
				displayName,
				logoUrl,
				logoDarkUrl,
				faviconUrl,
				primaryColorLight,
				primaryColorDark,
				pageBgLight,
				pageBgDark,
				cardBgLight,
				cardBgDark,
				borderRadius,
				supportUrl,
				privacyUrl,
				termsUrl,
				footerText,
				BrandingThemeConfig.empty(),
				BrandingTextOverrides.empty(),
				updatedAt
		);
	}

	public static RealmBranding defaults(UUID realmId) {
		return new RealmBranding(
				realmId,
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				BrandingThemeConfig.empty(),
				BrandingTextOverrides.empty(),
				null
		);
	}

	public boolean isCustomized() {
		return this.displayName != null
				|| this.logoUrl != null
				|| this.logoDarkUrl != null
				|| this.faviconUrl != null
				|| hasCssOverrides()
				|| hasThemeOverrides()
				|| hasTextOverrides()
				|| this.supportUrl != null
				|| this.privacyUrl != null
				|| this.termsUrl != null
				|| this.footerText != null;
	}

	public boolean hasCssOverrides() {
		return this.primaryColorLight != null
				|| this.primaryColorDark != null
				|| this.pageBgLight != null
				|| this.pageBgDark != null
				|| this.cardBgLight != null
				|| this.cardBgDark != null
				|| this.borderRadius != null;
	}

	public boolean hasThemeOverrides() {
		return this.themeConfig != null && !this.themeConfig.isEmpty();
	}

	public boolean hasTextOverrides() {
		return this.textOverrides != null && !this.textOverrides.isEmpty();
	}

	public BrandingThemeConfig resolveEffectiveTheme() {
		return BrandingThemeConfig.resolveEffective(this);
	}

	/**
	 * Single source of truth for the effective brand display name across live auth screens,
	 * page titles, outside brand marks, and branding studios:
	 * organization display name (when in org context) -> realm branding displayName ->
	 * realm displayName -> fallback.
	 */
	public static String resolveEffectiveDisplayName(
			@Nullable RealmBranding branding,
			@Nullable String realmDisplayName,
			@Nullable String orgDisplayName,
			@Nullable String fallback
	) {
		if (orgDisplayName != null && !orgDisplayName.isBlank()) {
			return orgDisplayName.trim();
		}
		if (branding != null && branding.displayName() != null && !branding.displayName().isBlank()) {
			return branding.displayName().trim();
		}
		if (realmDisplayName != null && !realmDisplayName.isBlank()) {
			return realmDisplayName.trim();
		}
		return fallback != null ? fallback : "";
	}

	public String primaryForegroundLight() {
		return this.primaryColorLight != null ? computePrimaryForeground(this.primaryColorLight) : null;
	}

	public String primaryForegroundDark() {
		return this.primaryColorDark != null ? computePrimaryForeground(this.primaryColorDark) : null;
	}

	public String borderRadiusCssValue() {
		if (this.borderRadius == null) {
			return null;
		}
		return BORDER_RADIUS_CSS_VALUES.get(this.borderRadius.toLowerCase(Locale.ROOT));
	}

	public static String computePrimaryForeground(String hexColor) {
		if (hexColor == null || !HEX_COLOR_PATTERN.matcher(hexColor).matches()) {
			throw new IllegalArgumentException("Color must be a 6-digit hex value (#RRGGBB)");
		}
		double bgLuminance = relativeLuminance(hexColor);
		double contrastWithWhite = contrastRatio(LUMINANCE_WHITE, bgLuminance);
		double contrastWithDark = contrastRatio(bgLuminance, LUMINANCE_DARK);
		return contrastWithWhite >= contrastWithDark ? FOREGROUND_LIGHT : FOREGROUND_DARK;
	}

	public static double relativeLuminance(String hexColor) {
		if (hexColor == null || !HEX_COLOR_PATTERN.matcher(hexColor).matches()) {
			throw new IllegalArgumentException("Color must be a 6-digit hex value (#RRGGBB)");
		}
		int r = Integer.parseInt(hexColor.substring(1, 3), 16);
		int g = Integer.parseInt(hexColor.substring(3, 5), 16);
		int b = Integer.parseInt(hexColor.substring(5, 7), 16);

		double rl = linearizeChannel(r / 255.0);
		double gl = linearizeChannel(g / 255.0);
		double bl = linearizeChannel(b / 255.0);

		return 0.2126 * rl + 0.7152 * gl + 0.0722 * bl;
	}

	private static double linearizeChannel(double channel) {
		return channel <= 0.04045
				? channel / 12.92
				: Math.pow((channel + 0.055) / 1.055, 2.4);
	}

	private static double contrastRatio(double l1, double l2) {
		double lighter = Math.max(l1, l2);
		double darker = Math.min(l1, l2);
		return (lighter + 0.05) / (darker + 0.05);
	}

}
