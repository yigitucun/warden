package com.yigitucun.warden.branding.application;

import com.yigitucun.warden.branding.domain.BrandingTextOverrides;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig;
import org.jspecify.annotations.Nullable;

public record RealmBrandingUpdate(
		@Nullable String displayName,
		@Nullable String logoUrl,
		@Nullable String logoDarkUrl,
		@Nullable String faviconUrl,
		@Nullable String primaryColorLight,
		@Nullable String primaryColorDark,
		@Nullable String pageBgLight,
		@Nullable String pageBgDark,
		@Nullable String cardBgLight,
		@Nullable String cardBgDark,
		@Nullable String borderRadius,
		@Nullable String supportUrl,
		@Nullable String privacyUrl,
		@Nullable String termsUrl,
		@Nullable String footerText,
		@Nullable BrandingThemeConfig themeConfig,
		@Nullable BrandingTextOverrides textOverrides
) {

	public RealmBrandingUpdate(
			@Nullable String displayName,
			@Nullable String logoUrl,
			@Nullable String logoDarkUrl,
			@Nullable String faviconUrl,
			@Nullable String primaryColorLight,
			@Nullable String primaryColorDark,
			@Nullable String pageBgLight,
			@Nullable String pageBgDark,
			@Nullable String cardBgLight,
			@Nullable String cardBgDark,
			@Nullable String borderRadius,
			@Nullable String supportUrl,
			@Nullable String privacyUrl,
			@Nullable String termsUrl,
			@Nullable String footerText
	) {
		this(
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
				null,
				null
		);
	}

}
