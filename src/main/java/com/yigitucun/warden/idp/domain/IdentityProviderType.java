package com.yigitucun.warden.idp.domain;

import java.util.Locale;
import java.util.Optional;

public enum IdentityProviderType {

	GOOGLE(IdentityProviderPreset.GOOGLE),
	GITHUB(IdentityProviderPreset.GITHUB),
	MICROSOFT(IdentityProviderPreset.MICROSOFT),
	DISCORD(IdentityProviderPreset.DISCORD),
	GITLAB(IdentityProviderPreset.GITLAB),
	LINKEDIN(IdentityProviderPreset.LINKEDIN),
	FACEBOOK(IdentityProviderPreset.FACEBOOK),
	X(IdentityProviderPreset.X),
	OIDC(IdentityProviderPreset.OIDC),
	OAUTH2(IdentityProviderPreset.OAUTH2);

	private final IdentityProviderPreset preset;

	IdentityProviderType(IdentityProviderPreset preset) {
		this.preset = preset;
	}

	public IdentityProviderPreset preset() {
		return this.preset;
	}

	public String alias() {
		return this.preset.key();
	}

	public String defaultDisplayName() {
		return this.preset.defaultDisplayName();
	}

	public String defaultScopes() {
		return this.preset.defaultScopes();
	}

	public boolean oidc() {
		return this.preset.isOidc();
	}

	public String authorizationEndpoint() {
		return this.preset.authorizationUri();
	}

	public String tokenEndpoint() {
		return this.preset.tokenUri();
	}

	public String userInfoEndpoint() {
		return this.preset.userInfoUri();
	}

	public String emailsEndpoint() {
		return this.preset.emailsEndpoint();
	}

	public String iconName() {
		return this.preset.iconName();
	}

	public boolean isGeneric() {
		return this.preset.isGeneric();
	}

	public static Optional<IdentityProviderType> fromAlias(String alias) {
		return IdentityProviderPreset.fromKey(alias).map(IdentityProviderPreset::providerType);
	}

	public static IdentityProviderType parseType(String value) {
		if (value == null || value.isBlank()) {
			throw new IllegalArgumentException("Identity provider type is required");
		}
		String normalized = value.trim().toUpperCase(Locale.ROOT);
		for (IdentityProviderType type : values()) {
			if (type.name().equals(normalized) || type.alias().equalsIgnoreCase(normalized)) {
				return type;
			}
		}
		throw new IllegalArgumentException("Unsupported identity provider type: " + value);
	}

}
