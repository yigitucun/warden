package com.yigitucun.warden.admin.web;

import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderPreset;

public record AdminIdentityProviderForm(
		String presetKey,
		String alias,
		String displayName,
		boolean enabled,
		String clientId,
		String issuerUri,
		String authorizationUri,
		String tokenUri,
		String userInfoUri,
		String jwkSetUri,
		String scopes,
		String userIdAttribute,
		String emailAttribute,
		String nameAttribute,
		boolean autoCreateUsers
) {

	public static AdminIdentityProviderForm defaultsFor(IdentityProviderPreset preset) {
		return new AdminIdentityProviderForm(
				preset.key(),
				preset.isGeneric() ? "" : preset.key(),
				preset.defaultDisplayName(),
				true,
				"",
				emptyIfNull(preset.issuerUri()),
				emptyIfNull(preset.authorizationUri()),
				emptyIfNull(preset.tokenUri()),
				emptyIfNull(preset.userInfoUri()),
				emptyIfNull(preset.jwkSetUri()),
				emptyIfNull(preset.defaultScopes()),
				emptyIfNull(preset.userIdAttribute()),
				emptyIfNull(preset.emailAttribute()),
				emptyIfNull(preset.nameAttribute()),
				true
		);
	}

	public static AdminIdentityProviderForm fromProvider(IdentityProvider provider) {
		return new AdminIdentityProviderForm(
				provider.presetKey(),
				provider.alias(),
				provider.displayName(),
				provider.enabled(),
				provider.clientId(),
				emptyIfNull(provider.issuerUri()),
				emptyIfNull(provider.authorizationUri()),
				emptyIfNull(provider.tokenUri()),
				emptyIfNull(provider.userInfoUri()),
				emptyIfNull(provider.jwkSetUri()),
				emptyIfNull(provider.scopes()),
				emptyIfNull(provider.userIdAttribute()),
				emptyIfNull(provider.emailAttribute()),
				emptyIfNull(provider.nameAttribute()),
				provider.autoCreateUsers()
		);
	}

	private static String emptyIfNull(String value) {
		return value != null ? value : "";
	}

}
