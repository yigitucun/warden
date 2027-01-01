package com.yigitucun.warden.branding.domain;

import java.net.URI;
import java.util.Locale;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonInclude;
import org.jspecify.annotations.Nullable;

/**
 * Strongly typed Universal Login theme configuration stored as JSONB in
 * {@code realm_branding.theme_config}.
 *
 * <p>Individual sections and properties may be {@code null} when persisted so partial
 * realm customizations layer cleanly over built-in presets and legacy columns via
 * {@link #resolveEffective(RealmBranding)}.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record BrandingThemeConfig(
		@Nullable Colors colors,
		@Nullable Fonts fonts,
		@Nullable Borders borders,
		@Nullable Widget widget,
		@Nullable Page page
) {

	public static final int MIN_REFERENCE_TEXT_SIZE_PX = 12;
	public static final int MAX_REFERENCE_TEXT_SIZE_PX = 20;
	public static final int DEFAULT_REFERENCE_TEXT_SIZE_PX = 16;

	public static final int MIN_TITLE_SIZE_PCT = 100;
	public static final int MAX_TITLE_SIZE_PCT = 250;
	public static final int DEFAULT_TITLE_SIZE_PCT = 150;

	public static final int MIN_SUBTITLE_SIZE_PCT = 75;
	public static final int MAX_SUBTITLE_SIZE_PCT = 150;
	public static final int DEFAULT_SUBTITLE_SIZE_PCT = 88;

	public static final int MIN_TEXT_SIZE_PCT = 75;
	public static final int MAX_TEXT_SIZE_PCT = 130;
	public static final int DEFAULT_BODY_SIZE_PCT = 88;
	public static final int DEFAULT_BUTTONS_SIZE_PCT = 88;
	public static final int DEFAULT_INPUT_LABELS_SIZE_PCT = 88;
	public static final int DEFAULT_LINKS_SIZE_PCT = 88;

	public static final int MIN_BORDER_WEIGHT_PX = 0;
	public static final int MAX_BORDER_WEIGHT_PX = 4;
	public static final int DEFAULT_BORDER_WEIGHT_PX = 1;

	public static final int MIN_BORDER_RADIUS_PX = 0;
	public static final int MAX_BORDER_RADIUS_PX = 32;
	public static final int DEFAULT_CONTROL_RADIUS_PX = 6;
	public static final int DEFAULT_WIDGET_RADIUS_PX = 12;

	public static final int MIN_LOGO_HEIGHT_PX = 20;
	public static final int MAX_LOGO_HEIGHT_PX = 120;
	public static final int DEFAULT_LOGO_HEIGHT_PX = 48;

	private static final BrandingThemeConfig EMPTY = new BrandingThemeConfig(null, null, null, null, null);

	public enum LinkStyle {
		NORMAL("none"),
		UNDERLINED("underline");

		private final String cssValue;

		LinkStyle(String cssValue) {
			this.cssValue = cssValue;
		}

		public String cssValue() {
			return this.cssValue;
		}
	}

	public enum ShapeStyle {
		SHARP,
		ROUNDED,
		PILL
	}

	public enum LogoPosition {
		LEFT("left"),
		CENTER("center"),
		RIGHT("right"),
		NONE("none");

		private final String cssValue;

		LogoPosition(String cssValue) {
			this.cssValue = cssValue;
		}

		public String cssValue() {
			return this.cssValue;
		}
	}

	public enum TextAlignment {
		LEFT("left"),
		CENTER("center"),
		RIGHT("right");

		private final String cssValue;

		TextAlignment(String cssValue) {
			this.cssValue = cssValue;
		}

		public String cssValue() {
			return this.cssValue;
		}
	}

	public enum SocialButtonsLayout {
		TOP("top"),
		BOTTOM("bottom");

		private final String cssValue;

		SocialButtonsLayout(String cssValue) {
			this.cssValue = cssValue;
		}

		public String cssValue() {
			return this.cssValue;
		}
	}

	public enum PageLayout {
		LEFT("left"),
		CENTER("center"),
		RIGHT("right");

		private final String cssValue;

		PageLayout(String cssValue) {
			this.cssValue = cssValue;
		}

		public String cssValue() {
			return this.cssValue;
		}
	}

	public enum CaptchaWidgetTheme {
		AUTO("auto"),
		LIGHT("light"),
		DARK("dark");

		private final String cssValue;

		CaptchaWidgetTheme(String cssValue) {
			this.cssValue = cssValue;
		}

		public String cssValue() {
			return this.cssValue;
		}
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record Colors(
			@Nullable String primaryButton,
			@Nullable String primaryButtonLabel,
			@Nullable String secondaryButtonBorder,
			@Nullable String secondaryButtonLabel,
			@Nullable String baseFocusColor,
			@Nullable String baseHoverColor,
			@Nullable String linksColor,
			@Nullable String headerText,
			@Nullable String bodyText,
			@Nullable String widgetBackground,
			@Nullable String inputBackground,
			@Nullable String inputBorder,
			@Nullable String inputText,
			@Nullable String readOnlyBackground,
			@Nullable String pageBackground,
			@Nullable String widgetBorder,
			@Nullable String inputLabelsAndPlaceholders,
			@Nullable String icons,
			@Nullable String error,
			@Nullable String success
	) {

		public Colors(
				@Nullable String primaryButton,
				@Nullable String primaryButtonLabel,
				@Nullable String secondaryButtonBorder,
				@Nullable String secondaryButtonLabel,
				@Nullable String baseFocusColor,
				@Nullable String baseHoverColor,
				@Nullable String linksColor,
				@Nullable String headerText,
				@Nullable String bodyText,
				@Nullable String widgetBackground,
				@Nullable String inputBackground,
				@Nullable String inputBorder,
				@Nullable String inputText,
				@Nullable String readOnlyBackground,
				@Nullable String pageBackground
		) {
			this(
					primaryButton,
					primaryButtonLabel,
					secondaryButtonBorder,
					secondaryButtonLabel,
					baseFocusColor,
					baseHoverColor,
					linksColor,
					headerText,
					bodyText,
					widgetBackground,
					inputBackground,
					inputBorder,
					inputText,
					readOnlyBackground,
					pageBackground,
					null,
					null,
					null,
					null,
					null
			);
		}

		@JsonIgnore
		public boolean isEmpty() {
			return this.primaryButton == null
					&& this.primaryButtonLabel == null
					&& this.secondaryButtonBorder == null
					&& this.secondaryButtonLabel == null
					&& this.baseFocusColor == null
					&& this.baseHoverColor == null
					&& this.linksColor == null
					&& this.headerText == null
					&& this.bodyText == null
					&& this.widgetBackground == null
					&& this.inputBackground == null
					&& this.inputBorder == null
					&& this.inputText == null
					&& this.readOnlyBackground == null
					&& this.pageBackground == null
					&& this.widgetBorder == null
					&& this.inputLabelsAndPlaceholders == null
					&& this.icons == null
					&& this.error == null
					&& this.success == null;
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record Fonts(
			@Nullable BrandingFontFamily fontFamily,
			@Nullable Integer referenceTextSizePx,
			@Nullable Integer titleSizePct,
			@Nullable Boolean titleBold,
			@Nullable Integer subtitleSizePct,
			@Nullable Boolean subtitleBold,
			@Nullable Integer bodySizePct,
			@Nullable Boolean bodyBold,
			@Nullable Integer buttonsSizePct,
			@Nullable Boolean buttonsBold,
			@Nullable Integer inputLabelsSizePct,
			@Nullable Boolean inputLabelsBold,
			@Nullable Integer linksSizePct,
			@Nullable Boolean linksBold,
			@Nullable LinkStyle linksStyle
	) {

		@JsonIgnore
		public boolean isEmpty() {
			return this.fontFamily == null
					&& this.referenceTextSizePx == null
					&& this.titleSizePct == null
					&& this.titleBold == null
					&& this.subtitleSizePct == null
					&& this.subtitleBold == null
					&& this.bodySizePct == null
					&& this.bodyBold == null
					&& this.buttonsSizePct == null
					&& this.buttonsBold == null
					&& this.inputLabelsSizePct == null
					&& this.inputLabelsBold == null
					&& this.linksSizePct == null
					&& this.linksBold == null
					&& this.linksStyle == null;
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record Borders(
			@Nullable Integer buttonBorderWeightPx,
			@Nullable ShapeStyle buttonsStyle,
			@Nullable Integer buttonBorderRadiusPx,
			@Nullable Integer inputBorderWeightPx,
			@Nullable ShapeStyle inputsStyle,
			@Nullable Integer inputBorderRadiusPx,
			@Nullable Integer widgetCornerRadiusPx,
			@Nullable Integer widgetBorderWeightPx,
			@Nullable Boolean showWidgetShadow
	) {

		@JsonIgnore
		public boolean isEmpty() {
			return this.buttonBorderWeightPx == null
					&& this.buttonsStyle == null
					&& this.buttonBorderRadiusPx == null
					&& this.inputBorderWeightPx == null
					&& this.inputsStyle == null
					&& this.inputBorderRadiusPx == null
					&& this.widgetCornerRadiusPx == null
					&& this.widgetBorderWeightPx == null
					&& this.showWidgetShadow == null;
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record Widget(
			@Nullable LogoPosition logoPosition,
			@Nullable String logoUrl,
			@Nullable Integer logoHeightPx,
			@Nullable TextAlignment headerTextAlignment,
			@Nullable SocialButtonsLayout socialButtonsLayout,
			@Nullable CaptchaWidgetTheme captchaWidgetTheme
	) {

		public Widget(
				@Nullable LogoPosition logoPosition,
				@Nullable String logoUrl,
				@Nullable Integer logoHeightPx,
				@Nullable TextAlignment headerTextAlignment,
				@Nullable SocialButtonsLayout socialButtonsLayout
		) {
			this(logoPosition, logoUrl, logoHeightPx, headerTextAlignment, socialButtonsLayout, null);
		}

		@JsonIgnore
		public boolean isEmpty() {
			return this.logoPosition == null
					&& this.logoUrl == null
					&& this.logoHeightPx == null
					&& this.headerTextAlignment == null
					&& this.socialButtonsLayout == null
					&& this.captchaWidgetTheme == null;
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record Page(
			@Nullable String faviconUrl,
			@Nullable PageLayout pageLayout,
			@Nullable String backgroundColor,
			@Nullable String backgroundImageUrl
	) {

		@JsonIgnore
		public boolean isEmpty() {
			return this.faviconUrl == null
					&& this.pageLayout == null
					&& this.backgroundColor == null
					&& this.backgroundImageUrl == null;
		}

	}

	public static BrandingThemeConfig empty() {
		return EMPTY;
	}

	@JsonIgnore
	public boolean isEmpty() {
		return (this.colors == null || this.colors.isEmpty())
				&& (this.fonts == null || this.fonts.isEmpty())
				&& (this.borders == null || this.borders.isEmpty())
				&& (this.widget == null || this.widget.isEmpty())
				&& (this.page == null || this.page.isEmpty());
	}

	public boolean hasExplicitColors() {
		boolean colorsPresent = this.colors != null && !this.colors.isEmpty();
		boolean pageBgPresent = this.page != null && this.page.backgroundColor() != null;
		return colorsPresent || pageBgPresent;
	}

	public boolean hasExplicitLogoUrl() {
		return this.widget != null && this.widget.logoUrl() != null && !this.widget.logoUrl().isBlank();
	}

	public boolean hasExplicitFaviconUrl() {
		return this.page != null && this.page.faviconUrl() != null && !this.page.faviconUrl().isBlank();
	}

	public @Nullable String effectivePageBackground() {
		if (this.page != null && this.page.backgroundColor() != null) {
			return this.page.backgroundColor();
		}
		if (this.colors != null && this.colors.pageBackground() != null) {
			return this.colors.pageBackground();
		}
		return null;
	}

	@JsonIgnore
	public boolean isLightWidgetSurface() {
		String widgetBg = this.colors != null && isValidHex(this.colors.widgetBackground())
				? this.colors.widgetBackground()
				: BrandingThemePresets.defaultPreset().themeConfig().colors().widgetBackground();
		return isLightHex(widgetBg);
	}

	@JsonIgnore
	public boolean isLightPageSurface() {
		String pageBg = effectivePageBackground();
		if (!isValidHex(pageBg)) {
			pageBg = BrandingThemePresets.defaultPreset().themeConfig().colors().pageBackground();
		}
		return isLightHex(pageBg);
	}

	@JsonIgnore
	public String effectiveCaptchaTheme() {
		CaptchaWidgetTheme configured = this.widget != null ? this.widget.captchaWidgetTheme() : null;
		if (configured == CaptchaWidgetTheme.LIGHT) {
			return "light";
		}
		if (configured == CaptchaWidgetTheme.DARK) {
			return "dark";
		}
		return isLightWidgetSurface() ? "light" : "dark";
	}

	public static boolean isLightHex(String hex) {
		return RealmBranding.FOREGROUND_DARK.equals(RealmBranding.computePrimaryForeground(hex));
	}

	public static String defaultWidgetBorderColor(boolean lightWidget) {
		return lightWidget ? "#e4e4e7" : "#27272a";
	}

	public static String defaultInputLabelColor(boolean lightWidget) {
		return lightWidget ? "#52525b" : "#a1a1aa";
	}

	public static String defaultIconsColor(boolean lightWidget) {
		return lightWidget ? "#52525b" : "#a1a1aa";
	}

	public static String defaultErrorColor(boolean lightWidget) {
		return lightWidget ? "#d03c38" : "#f87171";
	}

	public static String defaultSuccessColor(boolean lightWidget) {
		return lightWidget ? "#13a688" : "#34d399";
	}

	public static BrandingThemeConfig validateAndNormalize(@Nullable BrandingThemeConfig input) {
		if (input == null) {
			return EMPTY;
		}
		Colors normalizedColors = validateColors(input.colors());
		Fonts normalizedFonts = validateFonts(input.fonts());
		Borders normalizedBorders = validateBorders(input.borders());
		Widget normalizedWidget = validateWidget(input.widget());
		Page normalizedPage = validatePage(input.page());

		if (normalizedColors == null
				&& normalizedFonts == null
				&& normalizedBorders == null
				&& normalizedWidget == null
				&& normalizedPage == null) {
			return EMPTY;
		}
		return new BrandingThemeConfig(
				normalizedColors,
				normalizedFonts,
				normalizedBorders,
				normalizedWidget,
				normalizedPage
		);
	}

	/**
	 * Resolves the effective Universal Login theme by layering:
	 * built-in default preset -> legacy {@code realm_branding} columns -> explicit {@code theme_config}.
	 */
	public static BrandingThemeConfig resolveEffective(@Nullable RealmBranding branding) {
		return resolveEffective(BrandingThemePresets.defaultPreset().themeConfig(), branding, true);
	}

	/**
	 * Resolves the effective Universal Login theme against a specific base preset and legacy color mode.
	 *
	 * @param basePreset the base preset supplying all defaults
	 * @param branding optional realm branding entity
	 * @param preferDarkLegacyColors whether legacy dark columns take precedence over light columns
	 * @return fully populated theme configuration with non-null sections and defaults
	 */
	public static BrandingThemeConfig resolveEffective(
			BrandingThemeConfig basePreset,
			@Nullable RealmBranding branding,
			boolean preferDarkLegacyColors
	) {
		BrandingThemeConfig base = basePreset != null ? basePreset : BrandingThemePresets.defaultPreset().themeConfig();
		BrandingThemeConfig explicit = branding != null && branding.themeConfig() != null
				? branding.themeConfig()
				: EMPTY;

		Colors baseColors = base.colors();
		Colors expColors = explicit.colors();

		String legacyPrimary = branding == null ? null : firstValidHex(
				preferDarkLegacyColors ? branding.primaryColorDark() : branding.primaryColorLight(),
				preferDarkLegacyColors ? branding.primaryColorLight() : branding.primaryColorDark()
		);
		String legacyPageBg = branding == null ? null : firstValidHex(
				preferDarkLegacyColors ? branding.pageBgDark() : branding.pageBgLight(),
				preferDarkLegacyColors ? branding.pageBgLight() : branding.pageBgDark()
		);
		String legacyCardBg = branding == null ? null : firstValidHex(
				preferDarkLegacyColors ? branding.cardBgDark() : branding.cardBgLight(),
				preferDarkLegacyColors ? branding.cardBgLight() : branding.cardBgDark()
		);

		String resolvedPrimary = firstValidHex(
				expColors != null ? expColors.primaryButton() : null,
				legacyPrimary,
				baseColors.primaryButton()
		);
		String resolvedPrimaryLabel;
		if (expColors != null && isValidHex(expColors.primaryButtonLabel())) {
			resolvedPrimaryLabel = expColors.primaryButtonLabel().toLowerCase(Locale.ROOT);
		}
		else if ((expColors != null && isValidHex(expColors.primaryButton())) || legacyPrimary != null) {
			resolvedPrimaryLabel = RealmBranding.computePrimaryForeground(resolvedPrimary);
		}
		else {
			resolvedPrimaryLabel = baseColors.primaryButtonLabel();
		}

		String explicitPageBg = firstValidHex(
				explicit.page() != null ? explicit.page().backgroundColor() : null,
				expColors != null ? expColors.pageBackground() : null
		);
		String resolvedPageBg = firstValidHex(
				explicitPageBg,
				legacyPageBg,
				base.page() != null ? base.page().backgroundColor() : null,
				baseColors.pageBackground()
		);
		String resolvedWidgetBg = firstValidHex(
				expColors != null ? expColors.widgetBackground() : null,
				legacyCardBg,
				baseColors.widgetBackground()
		);
		boolean widgetIsLight = isLightHex(resolvedWidgetBg);
		boolean baseWidgetIsLight = isLightHex(baseColors.widgetBackground());

		String resolvedWidgetBorder = firstValidHex(
				expColors != null ? expColors.widgetBorder() : null,
				widgetIsLight == baseWidgetIsLight ? baseColors.widgetBorder() : null,
				defaultWidgetBorderColor(widgetIsLight)
		);
		String resolvedInputLabels = firstValidHex(
				expColors != null ? expColors.inputLabelsAndPlaceholders() : null,
				widgetIsLight == baseWidgetIsLight ? baseColors.inputLabelsAndPlaceholders() : null,
				defaultInputLabelColor(widgetIsLight)
		);
		String resolvedIcons = firstValidHex(
				expColors != null ? expColors.icons() : null,
				widgetIsLight == baseWidgetIsLight ? baseColors.icons() : null,
				defaultIconsColor(widgetIsLight)
		);
		String resolvedError = firstValidHex(
				expColors != null ? expColors.error() : null,
				widgetIsLight == baseWidgetIsLight ? baseColors.error() : null,
				defaultErrorColor(widgetIsLight)
		);
		String resolvedSuccess = firstValidHex(
				expColors != null ? expColors.success() : null,
				widgetIsLight == baseWidgetIsLight ? baseColors.success() : null,
				defaultSuccessColor(widgetIsLight)
		);

		Colors resolvedColors = new Colors(
				resolvedPrimary,
				resolvedPrimaryLabel,
				firstValidHex(expColors != null ? expColors.secondaryButtonBorder() : null, baseColors.secondaryButtonBorder()),
				firstValidHex(expColors != null ? expColors.secondaryButtonLabel() : null, baseColors.secondaryButtonLabel()),
				firstValidHex(expColors != null ? expColors.baseFocusColor() : null,
						legacyPrimary != null && (expColors == null || expColors.baseFocusColor() == null) ? resolvedPrimary : null,
						baseColors.baseFocusColor()),
				firstValidHex(expColors != null ? expColors.baseHoverColor() : null, baseColors.baseHoverColor()),
				firstValidHex(expColors != null ? expColors.linksColor() : null, baseColors.linksColor()),
				firstValidHex(expColors != null ? expColors.headerText() : null, baseColors.headerText()),
				firstValidHex(expColors != null ? expColors.bodyText() : null, baseColors.bodyText()),
				resolvedWidgetBg,
				firstValidHex(expColors != null ? expColors.inputBackground() : null, baseColors.inputBackground()),
				firstValidHex(expColors != null ? expColors.inputBorder() : null, baseColors.inputBorder()),
				firstValidHex(expColors != null ? expColors.inputText() : null, baseColors.inputText()),
				firstValidHex(expColors != null ? expColors.readOnlyBackground() : null, baseColors.readOnlyBackground()),
				resolvedPageBg,
				resolvedWidgetBorder,
				resolvedInputLabels,
				resolvedIcons,
				resolvedError,
				resolvedSuccess
		);

		Fonts baseFonts = base.fonts();
		Fonts expFonts = explicit.fonts();
		Fonts resolvedFonts = new Fonts(
				coalesce(expFonts != null ? expFonts.fontFamily() : null, baseFonts.fontFamily(), BrandingFontFamily.GEIST),
				coalesce(expFonts != null ? expFonts.referenceTextSizePx() : null, baseFonts.referenceTextSizePx(), DEFAULT_REFERENCE_TEXT_SIZE_PX),
				coalesce(expFonts != null ? expFonts.titleSizePct() : null, baseFonts.titleSizePct(), DEFAULT_TITLE_SIZE_PCT),
				coalesce(expFonts != null ? expFonts.titleBold() : null, baseFonts.titleBold(), Boolean.TRUE),
				coalesce(expFonts != null ? expFonts.subtitleSizePct() : null, baseFonts.subtitleSizePct(), DEFAULT_SUBTITLE_SIZE_PCT),
				coalesce(expFonts != null ? expFonts.subtitleBold() : null, baseFonts.subtitleBold(), Boolean.FALSE),
				coalesce(expFonts != null ? expFonts.bodySizePct() : null, baseFonts.bodySizePct(), DEFAULT_BODY_SIZE_PCT),
				coalesce(expFonts != null ? expFonts.bodyBold() : null, baseFonts.bodyBold(), Boolean.FALSE),
				coalesce(expFonts != null ? expFonts.buttonsSizePct() : null, baseFonts.buttonsSizePct(), DEFAULT_BUTTONS_SIZE_PCT),
				coalesce(expFonts != null ? expFonts.buttonsBold() : null, baseFonts.buttonsBold(), Boolean.TRUE),
				coalesce(expFonts != null ? expFonts.inputLabelsSizePct() : null, baseFonts.inputLabelsSizePct(), DEFAULT_INPUT_LABELS_SIZE_PCT),
				coalesce(expFonts != null ? expFonts.inputLabelsBold() : null, baseFonts.inputLabelsBold(), Boolean.FALSE),
				coalesce(expFonts != null ? expFonts.linksSizePct() : null, baseFonts.linksSizePct(), DEFAULT_LINKS_SIZE_PCT),
				coalesce(expFonts != null ? expFonts.linksBold() : null, baseFonts.linksBold(), Boolean.TRUE),
				coalesce(expFonts != null ? expFonts.linksStyle() : null, baseFonts.linksStyle(), LinkStyle.NORMAL)
		);

		Borders baseBorders = base.borders();
		Borders expBorders = explicit.borders();
		Integer legacyRadiusPx = branding != null ? legacyBorderRadiusToPx(branding.borderRadius()) : null;
		ShapeStyle legacyShapeStyle = (legacyRadiusPx != null && legacyRadiusPx == 0) ? ShapeStyle.SHARP : null;
		Integer legacyControlRadiusPx = legacyRadiusPx == null ? null : Math.max(0, Math.min(MAX_BORDER_RADIUS_PX, legacyRadiusPx));

		Borders resolvedBorders = new Borders(
				coalesce(expBorders != null ? expBorders.buttonBorderWeightPx() : null, baseBorders.buttonBorderWeightPx(), DEFAULT_BORDER_WEIGHT_PX),
				coalesce(expBorders != null ? expBorders.buttonsStyle() : null, legacyShapeStyle, baseBorders.buttonsStyle(), ShapeStyle.ROUNDED),
				coalesce(expBorders != null ? expBorders.buttonBorderRadiusPx() : null, legacyControlRadiusPx, baseBorders.buttonBorderRadiusPx(), DEFAULT_CONTROL_RADIUS_PX),
				coalesce(expBorders != null ? expBorders.inputBorderWeightPx() : null, baseBorders.inputBorderWeightPx(), DEFAULT_BORDER_WEIGHT_PX),
				coalesce(expBorders != null ? expBorders.inputsStyle() : null, legacyShapeStyle, baseBorders.inputsStyle(), ShapeStyle.ROUNDED),
				coalesce(expBorders != null ? expBorders.inputBorderRadiusPx() : null, legacyControlRadiusPx, baseBorders.inputBorderRadiusPx(), DEFAULT_CONTROL_RADIUS_PX),
				coalesce(expBorders != null ? expBorders.widgetCornerRadiusPx() : null, legacyRadiusPx, baseBorders.widgetCornerRadiusPx(), DEFAULT_WIDGET_RADIUS_PX),
				coalesce(expBorders != null ? expBorders.widgetBorderWeightPx() : null, baseBorders.widgetBorderWeightPx(), DEFAULT_BORDER_WEIGHT_PX),
				coalesce(expBorders != null ? expBorders.showWidgetShadow() : null, baseBorders.showWidgetShadow(), Boolean.TRUE)
		);

		Widget baseWidget = base.widget();
		Widget expWidget = explicit.widget();
		String resolvedLogoUrl = firstNonBlank(
				expWidget != null ? expWidget.logoUrl() : null,
				branding != null ? branding.logoUrl() : null,
				baseWidget.logoUrl()
		);
		Widget resolvedWidget = new Widget(
				coalesce(expWidget != null ? expWidget.logoPosition() : null, baseWidget.logoPosition(), LogoPosition.CENTER),
				resolvedLogoUrl,
				coalesce(expWidget != null ? expWidget.logoHeightPx() : null, baseWidget.logoHeightPx(), DEFAULT_LOGO_HEIGHT_PX),
				coalesce(expWidget != null ? expWidget.headerTextAlignment() : null, baseWidget.headerTextAlignment(), TextAlignment.CENTER),
				coalesce(expWidget != null ? expWidget.socialButtonsLayout() : null, baseWidget.socialButtonsLayout(), SocialButtonsLayout.BOTTOM),
				coalesce(expWidget != null ? expWidget.captchaWidgetTheme() : null, baseWidget.captchaWidgetTheme(), CaptchaWidgetTheme.AUTO)
		);

		Page basePage = base.page();
		Page expPage = explicit.page();
		String resolvedFaviconUrl = firstNonBlank(
				expPage != null ? expPage.faviconUrl() : null,
				branding != null ? branding.faviconUrl() : null,
				basePage.faviconUrl()
		);
		String resolvedBgImageUrl = firstNonBlank(
				expPage != null ? expPage.backgroundImageUrl() : null,
				basePage.backgroundImageUrl()
		);
		Page resolvedPage = new Page(
				resolvedFaviconUrl,
				coalesce(expPage != null ? expPage.pageLayout() : null, basePage.pageLayout(), PageLayout.CENTER),
				resolvedPageBg,
				resolvedBgImageUrl
		);

		return new BrandingThemeConfig(
				resolvedColors,
				resolvedFonts,
				resolvedBorders,
				resolvedWidget,
				resolvedPage
		);
	}

	/**
	 * Layers Organization Branding overrides ({@code logoUrl}, {@code primaryColor},
	 * {@code pageBackgroundColor}) on top of a resolved realm theme.
	 */
	public BrandingThemeConfig withOrganizationOverrides(
			@Nullable String orgLogoUrl,
			@Nullable String orgPrimaryColor,
			@Nullable String orgPageBackgroundColor
	) {
		Colors currentColors = this.colors;
		Widget currentWidget = this.widget;
		Page currentPage = this.page;

		boolean hasValidPrimary = isValidHex(orgPrimaryColor);
		boolean hasValidPageBg = isValidHex(orgPageBackgroundColor);
		String safeOrgLogo = isSafeAssetUrl(orgLogoUrl) ? orgLogoUrl.trim() : null;

		if (!hasValidPrimary && !hasValidPageBg && safeOrgLogo == null) {
			return this;
		}

		Colors nextColors = currentColors;
		if (currentColors != null && (hasValidPrimary || hasValidPageBg)) {
			String primary = hasValidPrimary ? orgPrimaryColor.toLowerCase(Locale.ROOT) : currentColors.primaryButton();
			String primaryLabel = hasValidPrimary
					? RealmBranding.computePrimaryForeground(primary)
					: currentColors.primaryButtonLabel();
			String focus = hasValidPrimary ? primary : currentColors.baseFocusColor();
			String link = hasValidPrimary ? primary : currentColors.linksColor();
			String pageBg = hasValidPageBg
					? orgPageBackgroundColor.toLowerCase(Locale.ROOT)
					: currentColors.pageBackground();
			nextColors = new Colors(
					primary,
					primaryLabel,
					currentColors.secondaryButtonBorder(),
					currentColors.secondaryButtonLabel(),
					focus,
					currentColors.baseHoverColor(),
					link,
					currentColors.headerText(),
					currentColors.bodyText(),
					currentColors.widgetBackground(),
					currentColors.inputBackground(),
					currentColors.inputBorder(),
					currentColors.inputText(),
					currentColors.readOnlyBackground(),
					pageBg,
					currentColors.widgetBorder(),
					currentColors.inputLabelsAndPlaceholders(),
					currentColors.icons(),
					currentColors.error(),
					currentColors.success()
			);
		}

		Widget nextWidget = currentWidget;
		if (currentWidget != null && safeOrgLogo != null) {
			nextWidget = new Widget(
					currentWidget.logoPosition(),
					safeOrgLogo,
					currentWidget.logoHeightPx(),
					currentWidget.headerTextAlignment(),
					currentWidget.socialButtonsLayout(),
					currentWidget.captchaWidgetTheme()
			);
		}

		Page nextPage = currentPage;
		if (currentPage != null && hasValidPageBg) {
			nextPage = new Page(
					currentPage.faviconUrl(),
					currentPage.pageLayout(),
					orgPageBackgroundColor.toLowerCase(Locale.ROOT),
					null
			);
		}

		return new BrandingThemeConfig(nextColors, this.fonts, this.borders, nextWidget, nextPage);
	}

	public static @Nullable String mapWidgetRadiusToLegacyBucket(@Nullable Integer widgetCornerRadiusPx) {
		if (widgetCornerRadiusPx == null) {
			return null;
		}
		if (widgetCornerRadiusPx <= 0) {
			return "sharp";
		}
		if (widgetCornerRadiusPx <= 4) {
			return "sm";
		}
		if (widgetCornerRadiusPx <= 10) {
			return "md";
		}
		if (widgetCornerRadiusPx <= 12) {
			return "lg";
		}
		return "xl";
	}

	public static @Nullable Integer legacyBorderRadiusToPx(@Nullable String legacyBorderRadius) {
		if (legacyBorderRadius == null || legacyBorderRadius.isBlank()) {
			return null;
		}
		return switch (legacyBorderRadius.trim().toLowerCase(Locale.ROOT)) {
			case "sharp" -> 0;
			case "sm" -> 4;
			case "md" -> 10;
			case "lg" -> 12;
			case "xl" -> 16;
			default -> null;
		};
	}

	public static boolean isSafeHttpsUrl(@Nullable String value) {
		if (value == null || value.isBlank()) {
			return false;
		}
		try {
			validateHttpsOnlyUrl(value, "URL");
			return true;
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
	}

	public static boolean isSafeAssetUrl(@Nullable String value) {
		if (value == null || value.isBlank()) {
			return false;
		}
		try {
			validateAssetUrl(value, "URL");
			return true;
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
	}

	public static @Nullable String validateAssetUrl(@Nullable String value, String fieldName) {
		String normalized = trimToNull(value);
		if (normalized == null) {
			return null;
		}
		rejectUnsafeUrlCharacters(normalized, fieldName);
		if (normalized.startsWith("/")) {
			if (normalized.startsWith("//")) {
				throw new IllegalArgumentException(fieldName + " must not be a protocol-relative URL");
			}
			parseStrictUri(normalized, fieldName);
			return normalized;
		}
		return validateHttpsUri(normalized, fieldName);
	}

	public static @Nullable String validateHttpsOnlyUrl(@Nullable String value, String fieldName) {
		String normalized = trimToNull(value);
		if (normalized == null) {
			return null;
		}
		rejectUnsafeUrlCharacters(normalized, fieldName);
		return validateHttpsUri(normalized, fieldName);
	}

	private static @Nullable Colors validateColors(@Nullable Colors c) {
		if (c == null) {
			return null;
		}
		Colors normalized = new Colors(
				validateHex(c.primaryButton(), "Theme primary button color"),
				validateHex(c.primaryButtonLabel(), "Theme primary button label color"),
				validateHex(c.secondaryButtonBorder(), "Theme secondary button border color"),
				validateHex(c.secondaryButtonLabel(), "Theme secondary button label color"),
				validateHex(c.baseFocusColor(), "Theme focus color"),
				validateHex(c.baseHoverColor(), "Theme hover color"),
				validateHex(c.linksColor(), "Theme links color"),
				validateHex(c.headerText(), "Theme header text color"),
				validateHex(c.bodyText(), "Theme body text color"),
				validateHex(c.widgetBackground(), "Theme widget background color"),
				validateHex(c.inputBackground(), "Theme input background color"),
				validateHex(c.inputBorder(), "Theme input border color"),
				validateHex(c.inputText(), "Theme input text color"),
				validateHex(c.readOnlyBackground(), "Theme read-only background color"),
				validateHex(c.pageBackground(), "Theme page background color"),
				validateHex(c.widgetBorder(), "Theme widget border color"),
				validateHex(c.inputLabelsAndPlaceholders(), "Theme input labels & placeholders color"),
				validateHex(c.icons(), "Theme icons color"),
				validateHex(c.error(), "Theme error color"),
				validateHex(c.success(), "Theme success color")
		);
		return normalized.isEmpty() ? null : normalized;
	}

	private static @Nullable Fonts validateFonts(@Nullable Fonts f) {
		if (f == null) {
			return null;
		}
		Fonts normalized = new Fonts(
				f.fontFamily(),
				validateRange(f.referenceTextSizePx(), MIN_REFERENCE_TEXT_SIZE_PX, MAX_REFERENCE_TEXT_SIZE_PX, "Reference text size (px)"),
				validateRange(f.titleSizePct(), MIN_TITLE_SIZE_PCT, MAX_TITLE_SIZE_PCT, "Title size (%)"),
				f.titleBold(),
				validateRange(f.subtitleSizePct(), MIN_SUBTITLE_SIZE_PCT, MAX_SUBTITLE_SIZE_PCT, "Subtitle size (%)"),
				f.subtitleBold(),
				validateRange(f.bodySizePct(), MIN_TEXT_SIZE_PCT, MAX_TEXT_SIZE_PCT, "Body text size (%)"),
				f.bodyBold(),
				validateRange(f.buttonsSizePct(), MIN_TEXT_SIZE_PCT, MAX_TEXT_SIZE_PCT, "Button text size (%)"),
				f.buttonsBold(),
				validateRange(f.inputLabelsSizePct(), MIN_TEXT_SIZE_PCT, MAX_TEXT_SIZE_PCT, "Input label size (%)"),
				f.inputLabelsBold(),
				validateRange(f.linksSizePct(), MIN_TEXT_SIZE_PCT, MAX_TEXT_SIZE_PCT, "Link text size (%)"),
				f.linksBold(),
				f.linksStyle()
		);
		return normalized.isEmpty() ? null : normalized;
	}

	private static @Nullable Borders validateBorders(@Nullable Borders b) {
		if (b == null) {
			return null;
		}
		Borders normalized = new Borders(
				validateRange(b.buttonBorderWeightPx(), MIN_BORDER_WEIGHT_PX, MAX_BORDER_WEIGHT_PX, "Button border weight (px)"),
				b.buttonsStyle(),
				validateRange(b.buttonBorderRadiusPx(), MIN_BORDER_RADIUS_PX, MAX_BORDER_RADIUS_PX, "Button border radius (px)"),
				validateRange(b.inputBorderWeightPx(), MIN_BORDER_WEIGHT_PX, MAX_BORDER_WEIGHT_PX, "Input border weight (px)"),
				b.inputsStyle(),
				validateRange(b.inputBorderRadiusPx(), MIN_BORDER_RADIUS_PX, MAX_BORDER_RADIUS_PX, "Input border radius (px)"),
				validateRange(b.widgetCornerRadiusPx(), MIN_BORDER_RADIUS_PX, MAX_BORDER_RADIUS_PX, "Widget corner radius (px)"),
				validateRange(b.widgetBorderWeightPx(), MIN_BORDER_WEIGHT_PX, MAX_BORDER_WEIGHT_PX, "Widget border weight (px)"),
				b.showWidgetShadow()
		);
		return normalized.isEmpty() ? null : normalized;
	}

	private static @Nullable Widget validateWidget(@Nullable Widget w) {
		if (w == null) {
			return null;
		}
		Widget normalized = new Widget(
				w.logoPosition(),
				validateAssetUrl(w.logoUrl(), "Theme logo URL"),
				validateRange(w.logoHeightPx(), MIN_LOGO_HEIGHT_PX, MAX_LOGO_HEIGHT_PX, "Logo height (px)"),
				w.headerTextAlignment(),
				w.socialButtonsLayout(),
				w.captchaWidgetTheme()
		);
		return normalized.isEmpty() ? null : normalized;
	}

	private static @Nullable Page validatePage(@Nullable Page p) {
		if (p == null) {
			return null;
		}
		Page normalized = new Page(
				validateAssetUrl(p.faviconUrl(), "Theme favicon URL"),
				p.pageLayout(),
				validateHex(p.backgroundColor(), "Theme page background color"),
				validateHttpsOnlyUrl(p.backgroundImageUrl(), "Theme background image URL")
		);
		return normalized.isEmpty() ? null : normalized;
	}

	private static @Nullable String validateHex(@Nullable String value, String fieldName) {
		String normalized = trimToNull(value);
		if (normalized == null) {
			return null;
		}
		if (!isValidHex(normalized)) {
			throw new IllegalArgumentException(fieldName + " must be a valid 6-digit hex color (#RRGGBB)");
		}
		return normalized.toLowerCase(Locale.ROOT);
	}

	private static @Nullable Integer validateRange(@Nullable Integer value, int min, int max, String fieldName) {
		if (value == null) {
			return null;
		}
		if (value < min || value > max) {
			throw new IllegalArgumentException(fieldName + " must be between " + min + " and " + max);
		}
		return value;
	}

	private static boolean isValidHex(@Nullable String value) {
		return value != null && RealmBranding.HEX_COLOR_PATTERN.matcher(value).matches();
	}

	private static @Nullable String firstValidHex(@Nullable String... candidates) {
		for (String candidate : candidates) {
			if (isValidHex(candidate)) {
				return candidate.toLowerCase(Locale.ROOT);
			}
		}
		return null;
	}

	private static @Nullable String firstNonBlank(@Nullable String... candidates) {
		for (String candidate : candidates) {
			if (candidate != null && !candidate.isBlank()) {
				return candidate.trim();
			}
		}
		return null;
	}

	@SafeVarargs
	private static <T> T coalesce(@Nullable T... candidates) {
		for (T candidate : candidates) {
			if (candidate != null) {
				return candidate;
			}
		}
		throw new IllegalStateException("Expected at least one non-null fallback value");
	}

	private static String validateHttpsUri(String normalized, String fieldName) {
		URI uri = parseStrictUri(normalized, fieldName);
		String scheme = uri.getScheme();
		if (scheme == null || !scheme.equalsIgnoreCase("https")) {
			throw new IllegalArgumentException(fieldName + " must use https://");
		}
		if (uri.getHost() == null || uri.getHost().isBlank()) {
			throw new IllegalArgumentException(fieldName + " must include a valid host");
		}
		if (uri.getUserInfo() != null) {
			throw new IllegalArgumentException(fieldName + " must not contain user info");
		}
		return normalized;
	}

	private static URI parseStrictUri(String value, String fieldName) {
		try {
			return URI.create(value);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException(fieldName + " is not a valid URL");
		}
	}

	private static void rejectUnsafeUrlCharacters(String value, String fieldName) {
		if (value.length() > RealmBranding.MAX_URL_LENGTH) {
			throw new IllegalArgumentException(fieldName + " must not exceed " + RealmBranding.MAX_URL_LENGTH + " characters");
		}
		for (int i = 0; i < value.length(); i++) {
			char ch = value.charAt(i);
			if (ch < 0x20
					|| ch == 0x7F
					|| Character.isWhitespace(ch)
					|| ch == '\\'
					|| ch == '\''
					|| ch == '"'
					|| ch == '('
					|| ch == ')'
					|| ch == ';'
					|| ch == '{'
					|| ch == '}'
					|| ch == '<'
					|| ch == '>') {
				throw new IllegalArgumentException(fieldName + " contains invalid characters");
			}
		}
	}

	private static @Nullable String trimToNull(@Nullable String value) {
		if (value == null) {
			return null;
		}
		String trimmed = value.trim();
		return trimmed.isEmpty() ? null : trimmed;
	}

}
