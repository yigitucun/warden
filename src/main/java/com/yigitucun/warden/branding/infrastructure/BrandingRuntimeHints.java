package com.yigitucun.warden.branding.infrastructure;

import com.yigitucun.warden.branding.domain.BrandingFontFamily;
import com.yigitucun.warden.branding.domain.BrandingTextOverrides;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig;
import com.yigitucun.warden.branding.domain.BrandingThemePresets;
import org.springframework.aot.hint.BindingReflectionHintsRegistrar;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;

public class BrandingRuntimeHints implements RuntimeHintsRegistrar {

	@Override
	public void registerHints(RuntimeHints hints, ClassLoader classLoader) {
		new BindingReflectionHintsRegistrar().registerReflectionHints(
				hints.reflection(),
				BrandingThemeConfig.class,
				BrandingThemeConfig.Colors.class,
				BrandingThemeConfig.Fonts.class,
				BrandingThemeConfig.Borders.class,
				BrandingThemeConfig.Widget.class,
				BrandingThemeConfig.Page.class,
				BrandingThemeConfig.LinkStyle.class,
				BrandingThemeConfig.ShapeStyle.class,
				BrandingThemeConfig.LogoPosition.class,
				BrandingThemeConfig.TextAlignment.class,
				BrandingThemeConfig.SocialButtonsLayout.class,
				BrandingThemeConfig.PageLayout.class,
				BrandingFontFamily.class,
				BrandingThemePresets.ThemePreset.class,
				BrandingTextOverrides.class
		);
	}

}
