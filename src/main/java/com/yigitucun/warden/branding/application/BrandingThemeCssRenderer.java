package com.yigitucun.warden.branding.application;

import java.util.Locale;

import com.yigitucun.warden.branding.domain.BrandingFontFamily;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Borders;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Colors;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Fonts;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.LinkStyle;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Page;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.ShapeStyle;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Widget;
import com.yigitucun.warden.branding.domain.BrandingThemePresets;
import com.yigitucun.warden.branding.domain.RealmBranding;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Component;

/**
 * Generates strict-CSP external stylesheet rules ({@code --wb-*} custom properties plus
 * on-demand {@code @font-face} declarations for only the active {@link BrandingFontFamily}).
 *
 * <p>All colors, numeric dimensions, and URLs are defense-in-depth sanitized right before
 * serialization so tampered persistence rows can never inject arbitrary CSS syntax.
 */
@Component
public class BrandingThemeCssRenderer {

	private static final String LATIN_UNICODE_RANGE =
			"U+0000-00FF, U+0131, U+0152-0153, U+02BB-02BC, U+02C6, U+02DA, U+02DC, "
					+ "U+0304, U+0308, U+0329, U+2000-206F, U+20AC, U+2122, U+2191, U+2193, "
					+ "U+2212, U+2215, U+FEFF, U+FFFD";

	private static final String LATIN_EXT_UNICODE_RANGE =
			"U+0100-02BA, U+02BD-02C5, U+02C7-02CC, U+02CE-02D7, U+02DD-02FF, U+0304, U+0308, "
					+ "U+0329, U+1D00-1DBF, U+1E00-1E9F, U+1EF2-1EFF, U+2020, U+20A0-20AB, "
					+ "U+20AD-20C0, U+2113, U+2C60-2C7F, U+A720-A7FF";

	private static final String WIDGET_SHADOW_CSS =
			"0 10px 25px -5px rgb(0 0 0 / 0.14), 0 4px 10px -6px rgb(0 0 0 / 0.10)";

	/**
	 * Renders the theme stylesheet for a realm.
	 *
	 * <p>When explicit theme colors are configured in {@code theme_config}, the chosen
	 * Universal Login palette is emitted uniformly for both light and dark color schemes.
	 * When {@code theme_config} has no explicit colors (default or legacy v1.6.1 realm),
	 * light and dark palettes remain responsive to {@code html.dark} while honoring legacy
	 * {@code realm_branding} columns.
	 */
	public String renderForRealm(@Nullable RealmBranding branding) {
		boolean hasExplicitThemeColors = branding != null
				&& branding.themeConfig() != null
				&& branding.themeConfig().hasExplicitColors();

		if (hasExplicitThemeColors) {
			return render(BrandingThemeConfig.resolveEffective(branding));
		}

		BrandingThemeConfig darkResolved = BrandingThemeConfig.resolveEffective(
				BrandingThemePresets.defaultPreset().themeConfig(), branding, true);
		BrandingThemeConfig lightResolved = BrandingThemeConfig.resolveEffective(
				BrandingThemePresets.defaultLightPreset().themeConfig(), branding, false);

		// Keep a single consistent font family across light/dark when theme_config does not set one.
		BrandingFontFamily activeFont = (branding != null
				&& branding.themeConfig() != null
				&& branding.themeConfig().fonts() != null
				&& branding.themeConfig().fonts().fontFamily() != null)
				? branding.themeConfig().fonts().fontFamily()
				: darkResolved.fonts().fontFamily();

		StringBuilder css = new StringBuilder(2048);
		appendFontFace(css, activeFont);

		css.append(":root {\n");
		appendLayoutAndTypographyTokens(css, darkResolved, activeFont);
		css.append("}\n\n");

		css.append(":root:not(.dark) {\n");
		appendColorTokens(css, lightResolved.colors(), lightResolved.page());
		css.append("}\n\n");

		css.append(".dark {\n");
		appendColorTokens(css, darkResolved.colors(), darkResolved.page());
		css.append("}\n");
		return css.toString();
	}

	/**
	 * Renders a single resolved {@link BrandingThemeConfig} into sanitized CSS containing
	 * only the active font's {@code @font-face} rule(s) (zero for {@link BrandingFontFamily#SYSTEM})
	 * and all {@code --wb-*} custom properties.
	 */
	public String render(BrandingThemeConfig resolvedTheme) {
		BrandingThemeConfig effective = resolvedTheme != null && resolvedTheme.colors() != null
				&& resolvedTheme.fonts() != null
				&& resolvedTheme.borders() != null
				&& resolvedTheme.widget() != null
				&& resolvedTheme.page() != null
				? resolvedTheme
				: BrandingThemeConfig.resolveEffective(null);

		BrandingFontFamily activeFont = effective.fonts().fontFamily() != null
				? effective.fonts().fontFamily()
				: BrandingFontFamily.GEIST;

		StringBuilder css = new StringBuilder(2048);
		appendFontFace(css, activeFont);

		css.append(":root, .dark {\n");
		appendColorTokens(css, effective.colors(), effective.page());
		appendLayoutAndTypographyTokens(css, effective, activeFont);
		css.append("}\n");
		return css.toString();
	}

	private static void appendFontFace(StringBuilder css, @Nullable BrandingFontFamily family) {
		if (family == null || !family.isSelfHosted() || family == BrandingFontFamily.GEIST || family.latinFontPath() == null) {
			return;
		}
		String weightRange = family.fontWeightRange() != null ? family.fontWeightRange() : "100 900";
		if (family.latinExtFontPath() != null) {
			css.append("@font-face {\n");
			css.append("  font-family: \"").append(family.displayName()).append("\";\n");
			css.append("  src: url(\"").append(family.latinExtFontPath()).append("\") format(\"woff2\");\n");
			css.append("  font-weight: ").append(weightRange).append(";\n");
			css.append("  font-style: normal;\n");
			css.append("  font-display: swap;\n");
			css.append("  unicode-range: ").append(LATIN_EXT_UNICODE_RANGE).append(";\n");
			css.append("}\n\n");

			css.append("@font-face {\n");
			css.append("  font-family: \"").append(family.displayName()).append("\";\n");
			css.append("  src: url(\"").append(family.latinFontPath()).append("\") format(\"woff2\");\n");
			css.append("  font-weight: ").append(weightRange).append(";\n");
			css.append("  font-style: normal;\n");
			css.append("  font-display: swap;\n");
			css.append("  unicode-range: ").append(LATIN_UNICODE_RANGE).append(";\n");
			css.append("}\n\n");
		}
		else {
			css.append("@font-face {\n");
			css.append("  font-family: \"").append(family.displayName()).append("\";\n");
			css.append("  src: url(\"").append(family.latinFontPath()).append("\") format(\"woff2\");\n");
			css.append("  font-weight: ").append(weightRange).append(";\n");
			css.append("  font-style: normal;\n");
			css.append("  font-display: swap;\n");
			css.append("}\n\n");
		}
	}

	private static void appendColorTokens(StringBuilder css, Colors colors, Page page) {
		Colors fallback = BrandingThemePresets.defaultPreset().themeConfig().colors();
		String primary = safeHex(colors.primaryButton(), fallback.primaryButton());
		String primaryLabel = safeHex(colors.primaryButtonLabel(), RealmBranding.computePrimaryForeground(primary));
		String bodyText = safeHex(colors.bodyText(), fallback.bodyText());
		String widgetBg = safeHex(colors.widgetBackground(), fallback.widgetBackground());
		String pageBg = safeHex(
				page.backgroundColor() != null ? page.backgroundColor() : colors.pageBackground(),
				fallback.pageBackground()
		);

		boolean pageIsLight = isLightSurface(pageBg);
		boolean widgetIsLight = isLightSurface(widgetBg);
		String pageForeground = pageIsLight ? "#09090b" : "#fafafa";
		String pageMuted = pageIsLight ? "#52525b" : "#a1a1aa";
		String widgetMuted = contrastRatio(widgetBg, bodyText) >= 4.5
				? bodyText
				: (widgetIsLight ? "#52525b" : "#a1a1aa");
		String widgetBorder = safeHex(colors.widgetBorder(), BrandingThemeConfig.defaultWidgetBorderColor(widgetIsLight));
		String inputLabel = safeHex(colors.inputLabelsAndPlaceholders(), BrandingThemeConfig.defaultInputLabelColor(widgetIsLight));
		String iconColor = safeHex(colors.icons(), BrandingThemeConfig.defaultIconsColor(widgetIsLight));
		String errorColor = safeHex(colors.error(), BrandingThemeConfig.defaultErrorColor(widgetIsLight));
		String successColor = safeHex(colors.success(), BrandingThemeConfig.defaultSuccessColor(widgetIsLight));
		String divider = widgetBorder;

		appendProp(css, "--wb-color-scheme", widgetIsLight ? "light" : "dark");
		appendProp(css, "--wb-primary", primary);
		appendProp(css, "--wb-primary-label", primaryLabel);
		appendProp(css, "--wb-secondary-border", safeHex(colors.secondaryButtonBorder(), fallback.secondaryButtonBorder()));
		appendProp(css, "--wb-secondary-label", safeHex(colors.secondaryButtonLabel(), fallback.secondaryButtonLabel()));
		appendProp(css, "--wb-focus", safeHex(colors.baseFocusColor(), fallback.baseFocusColor()));
		appendProp(css, "--wb-hover", safeHex(colors.baseHoverColor(), fallback.baseHoverColor()));
		appendProp(css, "--wb-link", safeHex(colors.linksColor(), fallback.linksColor()));
		appendProp(css, "--wb-header-text", safeHex(colors.headerText(), fallback.headerText()));
		appendProp(css, "--wb-body-text", bodyText);
		appendProp(css, "--wb-widget-bg", widgetBg);
		appendProp(css, "--wb-input-bg", safeHex(colors.inputBackground(), fallback.inputBackground()));
		appendProp(css, "--wb-input-border", safeHex(colors.inputBorder(), fallback.inputBorder()));
		appendProp(css, "--wb-input-text", safeHex(colors.inputText(), fallback.inputText()));
		appendProp(css, "--wb-input-label", inputLabel);
		appendProp(css, "--wb-icon", iconColor);
		appendProp(css, "--wb-error", errorColor);
		appendProp(css, "--wb-success", successColor);
		appendProp(css, "--wb-readonly-bg", safeHex(colors.readOnlyBackground(), fallback.readOnlyBackground()));
		appendProp(css, "--wb-page-bg", pageBg);
		appendProp(css, "--wb-page-foreground", pageForeground);
		appendProp(css, "--wb-page-muted", pageMuted);
		appendProp(css, "--wb-widget-muted", widgetMuted);
		appendProp(css, "--wb-widget-border", widgetBorder);
		appendProp(css, "--wb-divider", divider);
	}

	private static boolean isLightSurface(String hex) {
		return RealmBranding.FOREGROUND_DARK.equals(RealmBranding.computePrimaryForeground(hex));
	}

	private static double contrastRatio(String hex1, String hex2) {
		double l1 = RealmBranding.relativeLuminance(hex1);
		double l2 = RealmBranding.relativeLuminance(hex2);
		double lighter = Math.max(l1, l2);
		double darker = Math.min(l1, l2);
		return (lighter + 0.05) / (darker + 0.05);
	}

	private static void appendLayoutAndTypographyTokens(
			StringBuilder css,
			BrandingThemeConfig theme,
			BrandingFontFamily activeFont
	) {
		Fonts fonts = theme.fonts();
		Borders borders = theme.borders();
		Widget widget = theme.widget();
		Page page = theme.page();

		String bgImage = BrandingThemeConfig.isSafeHttpsUrl(page.backgroundImageUrl())
				? "url(\"" + page.backgroundImageUrl().trim() + "\")"
				: "none";
		appendProp(css, "--wb-page-bg-image", bgImage);

		int basePx = clamp(fonts.referenceTextSizePx(),
				BrandingThemeConfig.MIN_REFERENCE_TEXT_SIZE_PX,
				BrandingThemeConfig.MAX_REFERENCE_TEXT_SIZE_PX,
				BrandingThemeConfig.DEFAULT_REFERENCE_TEXT_SIZE_PX);

		appendProp(css, "--wb-font-family", activeFont.cssFamily());
		appendProp(css, "--wb-font-size-base", basePx + "px");
		appendProp(css, "--wb-title-size", scaledPx(basePx, clamp(fonts.titleSizePct(),
				BrandingThemeConfig.MIN_TITLE_SIZE_PCT, BrandingThemeConfig.MAX_TITLE_SIZE_PCT,
				BrandingThemeConfig.DEFAULT_TITLE_SIZE_PCT)));
		appendProp(css, "--wb-title-weight", Boolean.TRUE.equals(fonts.titleBold()) ? "600" : "400");
		appendProp(css, "--wb-subtitle-size", scaledPx(basePx, clamp(fonts.subtitleSizePct(),
				BrandingThemeConfig.MIN_SUBTITLE_SIZE_PCT, BrandingThemeConfig.MAX_SUBTITLE_SIZE_PCT,
				BrandingThemeConfig.DEFAULT_SUBTITLE_SIZE_PCT)));
		appendProp(css, "--wb-subtitle-weight", Boolean.TRUE.equals(fonts.subtitleBold()) ? "600" : "400");
		appendProp(css, "--wb-body-size", scaledPx(basePx, clamp(fonts.bodySizePct(),
				BrandingThemeConfig.MIN_TEXT_SIZE_PCT, BrandingThemeConfig.MAX_TEXT_SIZE_PCT,
				BrandingThemeConfig.DEFAULT_BODY_SIZE_PCT)));
		appendProp(css, "--wb-body-weight", Boolean.TRUE.equals(fonts.bodyBold()) ? "600" : "400");
		appendProp(css, "--wb-btn-size", scaledPx(basePx, clamp(fonts.buttonsSizePct(),
				BrandingThemeConfig.MIN_TEXT_SIZE_PCT, BrandingThemeConfig.MAX_TEXT_SIZE_PCT,
				BrandingThemeConfig.DEFAULT_BUTTONS_SIZE_PCT)));
		appendProp(css, "--wb-btn-weight", Boolean.TRUE.equals(fonts.buttonsBold()) ? "600" : "500");
		appendProp(css, "--wb-label-size", scaledPx(basePx, clamp(fonts.inputLabelsSizePct(),
				BrandingThemeConfig.MIN_TEXT_SIZE_PCT, BrandingThemeConfig.MAX_TEXT_SIZE_PCT,
				BrandingThemeConfig.DEFAULT_INPUT_LABELS_SIZE_PCT)));
		appendProp(css, "--wb-label-weight", Boolean.TRUE.equals(fonts.inputLabelsBold()) ? "600" : "500");
		appendProp(css, "--wb-link-size", scaledPx(basePx, clamp(fonts.linksSizePct(),
				BrandingThemeConfig.MIN_TEXT_SIZE_PCT, BrandingThemeConfig.MAX_TEXT_SIZE_PCT,
				BrandingThemeConfig.DEFAULT_LINKS_SIZE_PCT)));
		appendProp(css, "--wb-link-weight", Boolean.TRUE.equals(fonts.linksBold()) ? "600" : "400");
		appendProp(css, "--wb-link-decoration",
				(fonts.linksStyle() != null ? fonts.linksStyle() : LinkStyle.NORMAL).cssValue());

		int btnBorderWeight = clamp(borders.buttonBorderWeightPx(),
				BrandingThemeConfig.MIN_BORDER_WEIGHT_PX, BrandingThemeConfig.MAX_BORDER_WEIGHT_PX,
				BrandingThemeConfig.DEFAULT_BORDER_WEIGHT_PX);
		int btnRadius = clamp(borders.buttonBorderRadiusPx(),
				BrandingThemeConfig.MIN_BORDER_RADIUS_PX, BrandingThemeConfig.MAX_BORDER_RADIUS_PX,
				BrandingThemeConfig.DEFAULT_CONTROL_RADIUS_PX);
		int inputBorderWeight = clamp(borders.inputBorderWeightPx(),
				BrandingThemeConfig.MIN_BORDER_WEIGHT_PX, BrandingThemeConfig.MAX_BORDER_WEIGHT_PX,
				BrandingThemeConfig.DEFAULT_BORDER_WEIGHT_PX);
		int inputRadius = clamp(borders.inputBorderRadiusPx(),
				BrandingThemeConfig.MIN_BORDER_RADIUS_PX, BrandingThemeConfig.MAX_BORDER_RADIUS_PX,
				BrandingThemeConfig.DEFAULT_CONTROL_RADIUS_PX);
		int widgetRadius = clamp(borders.widgetCornerRadiusPx(),
				BrandingThemeConfig.MIN_BORDER_RADIUS_PX, BrandingThemeConfig.MAX_BORDER_RADIUS_PX,
				BrandingThemeConfig.DEFAULT_WIDGET_RADIUS_PX);
		int widgetBorderWeight = clamp(borders.widgetBorderWeightPx(),
				BrandingThemeConfig.MIN_BORDER_WEIGHT_PX, BrandingThemeConfig.MAX_BORDER_WEIGHT_PX,
				BrandingThemeConfig.DEFAULT_BORDER_WEIGHT_PX);
		int logoHeight = clamp(widget.logoHeightPx(),
				BrandingThemeConfig.MIN_LOGO_HEIGHT_PX, BrandingThemeConfig.MAX_LOGO_HEIGHT_PX,
				BrandingThemeConfig.DEFAULT_LOGO_HEIGHT_PX);

		appendProp(css, "--wb-btn-border-width", btnBorderWeight + "px");
		appendProp(css, "--wb-btn-radius", resolveShapeRadius(borders.buttonsStyle(), btnRadius));
		appendProp(css, "--wb-input-border-width", inputBorderWeight + "px");
		appendProp(css, "--wb-input-radius", resolveShapeRadius(borders.inputsStyle(), inputRadius));
		appendProp(css, "--wb-widget-radius", widgetRadius + "px");
		appendProp(css, "--wb-widget-border-width", widgetBorderWeight + "px");
		appendProp(css, "--wb-widget-shadow", Boolean.TRUE.equals(borders.showWidgetShadow()) ? WIDGET_SHADOW_CSS : "none");
		appendProp(css, "--wb-logo-height", logoHeight + "px");
	}

	private static String resolveShapeRadius(@Nullable ShapeStyle style, int radiusPx) {
		if (style == ShapeStyle.SHARP) {
			return "0px";
		}
		if (style == ShapeStyle.PILL) {
			return "9999px";
		}
		return radiusPx + "px";
	}

	private static String scaledPx(int basePx, int pct) {
		double px = (basePx * pct) / 100.0;
		if (Math.abs(px - Math.rint(px)) < 0.005) {
			return ((int) Math.rint(px)) + "px";
		}
		String formatted = String.format(Locale.ROOT, "%.2f", px);
		if (formatted.endsWith("0")) {
			formatted = formatted.substring(0, formatted.length() - 1);
		}
		return formatted + "px";
	}

	private static int clamp(@Nullable Integer value, int min, int max, int fallback) {
		if (value == null) {
			return fallback;
		}
		return Math.max(min, Math.min(max, value));
	}

	private static String safeHex(@Nullable String candidate, String fallback) {
		if (candidate != null && RealmBranding.HEX_COLOR_PATTERN.matcher(candidate).matches()) {
			return candidate.toLowerCase(Locale.ROOT);
		}
		return fallback.toLowerCase(Locale.ROOT);
	}

	private static void appendProp(StringBuilder css, String name, String value) {
		css.append("  ").append(name).append(": ").append(value).append(";\n");
	}

}
