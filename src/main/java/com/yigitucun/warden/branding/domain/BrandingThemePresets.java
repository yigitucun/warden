package com.yigitucun.warden.branding.domain;

import java.util.List;
import java.util.Locale;
import java.util.Optional;

import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Borders;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.CaptchaWidgetTheme;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Colors;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Fonts;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.LinkStyle;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.LogoPosition;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Page;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.PageLayout;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.ShapeStyle;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.SocialButtonsLayout;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.TextAlignment;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Widget;

/**
 * Single Java source of truth for Warden's curated, WCAG-readable Universal Login theme presets.
 */
public final class BrandingThemePresets {

	public record ThemePreset(
			String id,
			String name,
			String description,
			BrandingThemeConfig themeConfig
	) {
	}

	public static final String WARDEN_DARK_ID = "warden-dark";
	public static final String CLEAN_LIGHT_ID = "clean-light";
	public static final String INDIGO_SAAS_ID = "indigo-saas";
	public static final String MINIMAL_SLATE_ID = "minimal-slate";
	public static final String WARM_EDITORIAL_ID = "warm-editorial";

	public static final ThemePreset WARDEN_DARK = new ThemePreset(
			WARDEN_DARK_ID,
			"Warden Dark",
			"High-contrast dark authentication surface paired with Geist typography.",
			new BrandingThemeConfig(
					new Colors(
							"#fafafa",
							"#09090b",
							"#27272a",
							"#fafafa",
							"#a1a1aa",
							"#27272a",
							"#e4e4e7",
							"#fafafa",
							"#a1a1aa",
							"#18181b",
							"#09090b",
							"#27272a",
							"#fafafa",
							"#27272a",
							"#09090b",
							"#27272a",
							"#a1a1aa",
							"#a1a1aa",
							"#f87171",
							"#34d399"
					),
					defaultFonts(BrandingFontFamily.GEIST),
					new Borders(1, ShapeStyle.ROUNDED, 6, 1, ShapeStyle.ROUNDED, 6, 12, 1, true),
					new Widget(LogoPosition.CENTER, null, 48, TextAlignment.CENTER, SocialButtonsLayout.BOTTOM, CaptchaWidgetTheme.AUTO),
					new Page(null, PageLayout.CENTER, "#09090b", null)
			)
	);

	public static final ThemePreset CLEAN_LIGHT = new ThemePreset(
			CLEAN_LIGHT_ID,
			"Clean Light",
			"Crisp light surface with high-contrast monochrome controls and Inter typography.",
			new BrandingThemeConfig(
					new Colors(
							"#18181b",
							"#ffffff",
							"#e4e4e7",
							"#18181b",
							"#18181b",
							"#f4f4f5",
							"#18181b",
							"#09090b",
							"#52525b",
							"#ffffff",
							"#ffffff",
							"#d4d4d8",
							"#09090b",
							"#f4f4f5",
							"#f8fafc",
							"#e4e4e7",
							"#52525b",
							"#52525b",
							"#d03c38",
							"#13a688"
					),
					defaultFonts(BrandingFontFamily.INTER),
					new Borders(1, ShapeStyle.ROUNDED, 6, 1, ShapeStyle.ROUNDED, 6, 12, 1, true),
					new Widget(LogoPosition.CENTER, null, 48, TextAlignment.CENTER, SocialButtonsLayout.BOTTOM, CaptchaWidgetTheme.AUTO),
					new Page(null, PageLayout.CENTER, "#f8fafc", null)
			)
	);

	public static final ThemePreset INDIGO_SAAS = new ThemePreset(
			INDIGO_SAAS_ID,
			"Indigo SaaS",
			"Modern SaaS palette with indigo primary actions, top social login buttons, and Plus Jakarta Sans.",
			new BrandingThemeConfig(
					new Colors(
							"#4f46e5",
							"#ffffff",
							"#e2e8f0",
							"#1e293b",
							"#4f46e5",
							"#eef2ff",
							"#4338ca",
							"#0f172a",
							"#475569",
							"#ffffff",
							"#ffffff",
							"#cbd5e1",
							"#0f172a",
							"#f1f5f9",
							"#eef2ff",
							"#cbd5e1",
							"#475569",
							"#475569",
							"#d03c38",
							"#13a688"
					),
					defaultFonts(BrandingFontFamily.PLUS_JAKARTA_SANS),
					new Borders(1, ShapeStyle.ROUNDED, 8, 1, ShapeStyle.ROUNDED, 8, 16, 1, true),
					new Widget(LogoPosition.CENTER, null, 48, TextAlignment.CENTER, SocialButtonsLayout.TOP, CaptchaWidgetTheme.AUTO),
					new Page(null, PageLayout.CENTER, "#eef2ff", null)
			)
	);

	public static final ThemePreset MINIMAL_SLATE = new ThemePreset(
			MINIMAL_SLATE_ID,
			"Minimal Slate",
			"Sharp architectural geometry with left-aligned headers and IBM Plex Sans.",
			new BrandingThemeConfig(
					new Colors(
							"#0f172a",
							"#f8fafc",
							"#cbd5e1",
							"#0f172a",
							"#334155",
							"#f1f5f9",
							"#0f172a",
							"#0f172a",
							"#475569",
							"#ffffff",
							"#ffffff",
							"#cbd5e1",
							"#0f172a",
							"#f1f5f9",
							"#f1f5f9",
							"#cbd5e1",
							"#475569",
							"#475569",
							"#d03c38",
							"#13a688"
					),
					defaultFonts(BrandingFontFamily.IBM_PLEX_SANS),
					new Borders(1, ShapeStyle.SHARP, 0, 1, ShapeStyle.SHARP, 0, 4, 1, false),
					new Widget(LogoPosition.LEFT, null, 40, TextAlignment.LEFT, SocialButtonsLayout.BOTTOM, CaptchaWidgetTheme.AUTO),
					new Page(null, PageLayout.CENTER, "#f1f5f9", null)
			)
	);

	public static final ThemePreset WARM_EDITORIAL = new ThemePreset(
			WARM_EDITORIAL_ID,
			"Warm Editorial",
			"Warm parchment surfaces and deep terracotta accents paired with Lora serif typography.",
			new BrandingThemeConfig(
					new Colors(
							"#7c2d12",
							"#fffbeb",
							"#d6d3d1",
							"#292524",
							"#9a3412",
							"#f5f5f4",
							"#9a3412",
							"#1c1917",
							"#57534e",
							"#fffdf9",
							"#ffffff",
							"#d6d3d1",
							"#1c1917",
							"#f5f5f4",
							"#f5f0e8",
							"#d6d3d1",
							"#57534e",
							"#57534e",
							"#c23b22",
							"#15803d"
					),
					defaultFonts(BrandingFontFamily.LORA),
					new Borders(1, ShapeStyle.ROUNDED, 6, 1, ShapeStyle.ROUNDED, 6, 10, 1, true),
					new Widget(LogoPosition.CENTER, null, 48, TextAlignment.CENTER, SocialButtonsLayout.BOTTOM, CaptchaWidgetTheme.AUTO),
					new Page(null, PageLayout.CENTER, "#f5f0e8", null)
			)
	);

	private static final List<ThemePreset> ALL_PRESETS = List.of(
			WARDEN_DARK,
			CLEAN_LIGHT,
			INDIGO_SAAS,
			MINIMAL_SLATE,
			WARM_EDITORIAL
	);

	private BrandingThemePresets() {
	}

	public static List<ThemePreset> all() {
		return ALL_PRESETS;
	}

	public static ThemePreset defaultPreset() {
		return WARDEN_DARK;
	}

	public static ThemePreset defaultLightPreset() {
		return CLEAN_LIGHT;
	}

	public static Optional<ThemePreset> findById(String id) {
		if (id == null || id.isBlank()) {
			return Optional.empty();
		}
		String normalized = id.trim().toLowerCase(Locale.ROOT);
		for (ThemePreset preset : ALL_PRESETS) {
			if (preset.id().equals(normalized)) {
				return Optional.of(preset);
			}
		}
		return Optional.empty();
	}

	private static Fonts defaultFonts(BrandingFontFamily fontFamily) {
		return new Fonts(
				fontFamily,
				BrandingThemeConfig.DEFAULT_REFERENCE_TEXT_SIZE_PX,
				BrandingThemeConfig.DEFAULT_TITLE_SIZE_PCT,
				true,
				BrandingThemeConfig.DEFAULT_SUBTITLE_SIZE_PCT,
				false,
				BrandingThemeConfig.DEFAULT_BODY_SIZE_PCT,
				false,
				BrandingThemeConfig.DEFAULT_BUTTONS_SIZE_PCT,
				true,
				BrandingThemeConfig.DEFAULT_INPUT_LABELS_SIZE_PCT,
				false,
				BrandingThemeConfig.DEFAULT_LINKS_SIZE_PCT,
				true,
				LinkStyle.NORMAL
		);
	}

}
