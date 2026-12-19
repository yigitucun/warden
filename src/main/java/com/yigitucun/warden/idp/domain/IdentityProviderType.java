package com.yigitucun.warden.idp.domain;

import java.util.Locale;
import java.util.Optional;

public enum IdentityProviderType {

	GOOGLE(
			"google",
			"Google",
			"openid email profile",
			true,
			"https://accounts.google.com/o/oauth2/v2/auth",
			"https://oauth2.googleapis.com/token",
			"https://openidconnect.googleapis.com/v1/userinfo",
			null,
			"google"
	),
	GITHUB(
			"github",
			"GitHub",
			"read:user user:email",
			false,
			"https://github.com/login/oauth/authorize",
			"https://github.com/login/oauth/access_token",
			"https://api.github.com/user",
			"https://api.github.com/user/emails",
			"github"
	);

	private final String alias;
	private final String defaultDisplayName;
	private final String defaultScopes;
	private final boolean oidc;
	private final String authorizationEndpoint;
	private final String tokenEndpoint;
	private final String userInfoEndpoint;
	private final String emailsEndpoint;
	private final String iconName;

	IdentityProviderType(
			String alias,
			String defaultDisplayName,
			String defaultScopes,
			boolean oidc,
			String authorizationEndpoint,
			String tokenEndpoint,
			String userInfoEndpoint,
			String emailsEndpoint,
			String iconName
	) {
		this.alias = alias;
		this.defaultDisplayName = defaultDisplayName;
		this.defaultScopes = defaultScopes;
		this.oidc = oidc;
		this.authorizationEndpoint = authorizationEndpoint;
		this.tokenEndpoint = tokenEndpoint;
		this.userInfoEndpoint = userInfoEndpoint;
		this.emailsEndpoint = emailsEndpoint;
		this.iconName = iconName;
	}

	public String alias() {
		return this.alias;
	}

	public String defaultDisplayName() {
		return this.defaultDisplayName;
	}

	public String defaultScopes() {
		return this.defaultScopes;
	}

	public boolean oidc() {
		return this.oidc;
	}

	public String authorizationEndpoint() {
		return this.authorizationEndpoint;
	}

	public String tokenEndpoint() {
		return this.tokenEndpoint;
	}

	public String userInfoEndpoint() {
		return this.userInfoEndpoint;
	}

	public String emailsEndpoint() {
		return this.emailsEndpoint;
	}

	public String iconName() {
		return this.iconName;
	}

	public static Optional<IdentityProviderType> fromAlias(String alias) {
		if (alias == null || alias.isBlank()) {
			return Optional.empty();
		}
		String normalized = alias.trim().toLowerCase(Locale.ROOT);
		for (IdentityProviderType type : values()) {
			if (type.alias.equals(normalized)) {
				return Optional.of(type);
			}
		}
		return Optional.empty();
	}

	public static IdentityProviderType parseType(String value) {
		if (value == null || value.isBlank()) {
			throw new IllegalArgumentException("Identity provider type is required");
		}
		String normalized = value.trim().toUpperCase(Locale.ROOT);
		for (IdentityProviderType type : values()) {
			if (type.name().equals(normalized) || type.alias.equalsIgnoreCase(normalized)) {
				return type;
			}
		}
		throw new IllegalArgumentException("Unsupported identity provider type: " + value);
	}

}
