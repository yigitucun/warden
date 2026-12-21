package com.yigitucun.warden.branding.application;

public record RealmBrandingUpdate(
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
		String footerText
) {
}
