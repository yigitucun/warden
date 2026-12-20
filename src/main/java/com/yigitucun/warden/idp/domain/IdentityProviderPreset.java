package com.yigitucun.warden.idp.domain;

import java.util.Locale;
import java.util.Optional;

public enum IdentityProviderPreset {

	GOOGLE(
			"google",
			"Google",
			IdentityProviderProtocol.OIDC,
			"https://accounts.google.com",
			"https://accounts.google.com/o/oauth2/v2/auth",
			"https://oauth2.googleapis.com/token",
			"https://openidconnect.googleapis.com/v1/userinfo",
			"https://www.googleapis.com/oauth2/v3/certs",
			"openid email profile",
			"sub",
			"email",
			"name",
			null,
			null,
			"application/json",
			"google",
			false,
			true,
			false
	),
	GITHUB(
			"github",
			"GitHub",
			IdentityProviderProtocol.OAUTH2,
			null,
			"https://github.com/login/oauth/authorize",
			"https://github.com/login/oauth/access_token",
			"https://api.github.com/user",
			null,
			"read:user user:email",
			"id",
			"email",
			"name",
			"login",
			"https://api.github.com/user/emails",
			"application/vnd.github+json",
			"github",
			false,
			true,
			false
	),
	MICROSOFT(
			"microsoft",
			"Microsoft",
			IdentityProviderProtocol.OIDC,
			"https://login.microsoftonline.com/common/v2.0",
			"https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
			"https://login.microsoftonline.com/common/oauth2/v2.0/token",
			"https://graph.microsoft.com/oidc/userinfo",
			"https://login.microsoftonline.com/common/discovery/v2.0/keys",
			"openid email profile",
			"sub",
			"email",
			"name",
			"preferred_username",
			null,
			"application/json",
			"microsoft",
			false,
			true,
			false
	),
	DISCORD(
			"discord",
			"Discord",
			IdentityProviderProtocol.OAUTH2,
			null,
			"https://discord.com/oauth2/authorize",
			"https://discord.com/api/oauth2/token",
			"https://discord.com/api/users/@me",
			null,
			"identify email",
			"id",
			"email",
			"global_name",
			"username",
			null,
			"application/json",
			"discord",
			false,
			true,
			false
	),
	GITLAB(
			"gitlab",
			"GitLab",
			IdentityProviderProtocol.OIDC,
			"https://gitlab.com",
			"https://gitlab.com/oauth/authorize",
			"https://gitlab.com/oauth/token",
			"https://gitlab.com/oauth/userinfo",
			"https://gitlab.com/oauth/discovery/keys",
			"openid email profile",
			"sub",
			"email",
			"name",
			"preferred_username",
			null,
			"application/json",
			"gitlab",
			false,
			true,
			false
	),
	LINKEDIN(
			"linkedin",
			"LinkedIn",
			IdentityProviderProtocol.OIDC,
			"https://www.linkedin.com/oauth",
			"https://www.linkedin.com/oauth/v2/authorization",
			"https://www.linkedin.com/oauth/v2/accessToken",
			"https://api.linkedin.com/v2/userinfo",
			"https://www.linkedin.com/oauth/openid/jwks",
			"openid profile email",
			"sub",
			"email",
			"name",
			null,
			null,
			"application/json",
			"linkedin",
			false,
			true,
			false
	),
	FACEBOOK(
			"facebook",
			"Facebook",
			IdentityProviderProtocol.OAUTH2,
			null,
			"https://www.facebook.com/v21.0/dialog/oauth",
			"https://graph.facebook.com/v21.0/oauth/access_token",
			"https://graph.facebook.com/v21.0/me?fields=id,name,email",
			null,
			"email public_profile",
			"id",
			"email",
			"name",
			null,
			null,
			"application/json",
			"facebook",
			false,
			true,
			false
	),
	X(
			"x",
			"X",
			IdentityProviderProtocol.OAUTH2,
			null,
			"https://x.com/i/oauth2/authorize",
			"https://api.x.com/2/oauth2/token",
			"https://api.x.com/2/users/me",
			null,
			"users.read tweet.read",
			"data.id",
			"email",
			"data.name",
			"data.username",
			null,
			"application/json",
			"x",
			false,
			true,
			true
	),
	OIDC(
			"oidc",
			"Generic OIDC",
			IdentityProviderProtocol.OIDC,
			null,
			null,
			null,
			null,
			null,
			"openid email profile",
			"sub",
			"email",
			"name",
			"preferred_username",
			null,
			"application/json",
			"oidc",
			true,
			true,
			false
	),
	OAUTH2(
			"oauth2",
			"Generic OAuth2",
			IdentityProviderProtocol.OAUTH2,
			null,
			null,
			null,
			null,
			null,
			"email profile",
			"id",
			"email",
			"name",
			"username",
			null,
			"application/json",
			"oauth2",
			true,
			true,
			false
	);

	private final String key;
	private final String defaultDisplayName;
	private final IdentityProviderProtocol protocol;
	private final String issuerUri;
	private final String authorizationUri;
	private final String tokenUri;
	private final String userInfoUri;
	private final String jwkSetUri;
	private final String defaultScopes;
	private final String userIdAttribute;
	private final String emailAttribute;
	private final String nameAttribute;
	private final String usernameAttribute;
	private final String emailsEndpoint;
	private final String userInfoAcceptHeader;
	private final String iconName;
	private final boolean generic;
	private final boolean pkceEnabled;
	private final boolean basicAuthTokenExchange;

	IdentityProviderPreset(
			String key,
			String defaultDisplayName,
			IdentityProviderProtocol protocol,
			String issuerUri,
			String authorizationUri,
			String tokenUri,
			String userInfoUri,
			String jwkSetUri,
			String defaultScopes,
			String userIdAttribute,
			String emailAttribute,
			String nameAttribute,
			String usernameAttribute,
			String emailsEndpoint,
			String userInfoAcceptHeader,
			String iconName,
			boolean generic,
			boolean pkceEnabled,
			boolean basicAuthTokenExchange
	) {
		this.key = key;
		this.defaultDisplayName = defaultDisplayName;
		this.protocol = protocol;
		this.issuerUri = issuerUri;
		this.authorizationUri = authorizationUri;
		this.tokenUri = tokenUri;
		this.userInfoUri = userInfoUri;
		this.jwkSetUri = jwkSetUri;
		this.defaultScopes = defaultScopes;
		this.userIdAttribute = userIdAttribute;
		this.emailAttribute = emailAttribute;
		this.nameAttribute = nameAttribute;
		this.usernameAttribute = usernameAttribute;
		this.emailsEndpoint = emailsEndpoint;
		this.userInfoAcceptHeader = userInfoAcceptHeader;
		this.iconName = iconName;
		this.generic = generic;
		this.pkceEnabled = pkceEnabled;
		this.basicAuthTokenExchange = basicAuthTokenExchange;
	}

	public String key() {
		return this.key;
	}

	public String defaultDisplayName() {
		return this.defaultDisplayName;
	}

	public IdentityProviderProtocol protocol() {
		return this.protocol;
	}

	public boolean isOidc() {
		return this.protocol.isOidc();
	}

	public String issuerUri() {
		return this.issuerUri;
	}

	public String authorizationUri() {
		return this.authorizationUri;
	}

	public String tokenUri() {
		return this.tokenUri;
	}

	public String userInfoUri() {
		return this.userInfoUri;
	}

	public String jwkSetUri() {
		return this.jwkSetUri;
	}

	public String defaultScopes() {
		return this.defaultScopes;
	}

	public String userIdAttribute() {
		return this.userIdAttribute;
	}

	public String emailAttribute() {
		return this.emailAttribute;
	}

	public String nameAttribute() {
		return this.nameAttribute;
	}

	public String usernameAttribute() {
		return this.usernameAttribute;
	}

	public String emailsEndpoint() {
		return this.emailsEndpoint;
	}

	public String userInfoAcceptHeader() {
		return this.userInfoAcceptHeader;
	}

	public String iconName() {
		return this.iconName;
	}

	public boolean isGeneric() {
		return this.generic;
	}

	public boolean isPkceEnabled() {
		return this.pkceEnabled;
	}

	public boolean useBasicAuthForTokenExchange() {
		return this.basicAuthTokenExchange;
	}

	public IdentityProviderType providerType() {
		return IdentityProviderType.valueOf(name());
	}

	public String descriptionKey() {
		return "admin.idp.preset." + this.key + ".description";
	}

	public static Optional<IdentityProviderPreset> fromKey(String key) {
		if (key == null || key.isBlank()) {
			return Optional.empty();
		}
		String normalized = key.trim().toLowerCase(Locale.ROOT);
		for (IdentityProviderPreset preset : values()) {
			if (preset.key.equals(normalized) || preset.name().equalsIgnoreCase(normalized)) {
				return Optional.of(preset);
			}
		}
		return Optional.empty();
	}

	public static IdentityProviderPreset parse(String value) {
		return fromKey(value)
				.orElseThrow(() -> new IllegalArgumentException("Unsupported identity provider preset: " + value));
	}

}
