package com.yigitucun.warden.idp.domain;

import java.time.Instant;
import java.util.UUID;

public record IdentityProvider(
		UUID id,
		UUID realmId,
		IdentityProviderType providerType,
		String presetKey,
		IdentityProviderProtocol protocol,
		String alias,
		String displayName,
		boolean enabled,
		String clientId,
		String encryptedClientSecret,
		String issuerUri,
		String authorizationUri,
		String tokenUri,
		String userInfoUri,
		String jwkSetUri,
		String scopes,
		String userIdAttribute,
		String emailAttribute,
		String nameAttribute,
		boolean autoCreateUsers,
		Instant createdAt,
		Instant updatedAt
) {

	public IdentityProvider(
			UUID id,
			UUID realmId,
			IdentityProviderType providerType,
			String alias,
			String displayName,
			boolean enabled,
			String clientId,
			String encryptedClientSecret,
			String scopes,
			boolean autoCreateUsers,
			Instant createdAt,
			Instant updatedAt
	) {
		this(
				id,
				realmId,
				providerType,
				providerType.preset().key(),
				providerType.preset().protocol(),
				alias,
				displayName,
				enabled,
				clientId,
				encryptedClientSecret,
				providerType.preset().issuerUri(),
				providerType.preset().authorizationUri(),
				providerType.preset().tokenUri(),
				providerType.preset().userInfoUri(),
				providerType.preset().jwkSetUri(),
				scopes,
				providerType.preset().userIdAttribute(),
				providerType.preset().emailAttribute(),
				providerType.preset().nameAttribute(),
				autoCreateUsers,
				createdAt,
				updatedAt
		);
	}

	public IdentityProviderPreset preset() {
		return IdentityProviderPreset.fromKey(this.presetKey).orElse(this.providerType.preset());
	}

	public boolean isOidc() {
		return this.protocol != null ? this.protocol.isOidc() : this.providerType.oidc();
	}

	public String iconName() {
		return preset().iconName();
	}

	public String effectiveIssuerUri() {
		return nonBlankOr(this.issuerUri, preset().issuerUri());
	}

	public String effectiveJwkSetUri() {
		return nonBlankOr(this.jwkSetUri, preset().jwkSetUri());
	}

	public String effectiveAuthorizationUri() {
		return nonBlankOr(this.authorizationUri, preset().authorizationUri());
	}

	public String effectiveTokenUri() {
		return nonBlankOr(this.tokenUri, preset().tokenUri());
	}

	public String effectiveUserInfoUri() {
		return nonBlankOr(this.userInfoUri, preset().userInfoUri());
	}

	public String effectiveUserIdAttribute() {
		return nonBlankOr(this.userIdAttribute, preset().userIdAttribute());
	}

	public String effectiveEmailAttribute() {
		return nonBlankOr(this.emailAttribute, preset().emailAttribute());
	}

	public String effectiveNameAttribute() {
		return nonBlankOr(this.nameAttribute, preset().nameAttribute());
	}

	public boolean hasClientSecret() {
		return this.encryptedClientSecret != null && !this.encryptedClientSecret.isBlank();
	}

	public IdentityProvider withEnabled(boolean nextEnabled, Instant now) {
		return new IdentityProvider(
				this.id,
				this.realmId,
				this.providerType,
				this.presetKey,
				this.protocol,
				this.alias,
				this.displayName,
				nextEnabled,
				this.clientId,
				this.encryptedClientSecret,
				this.issuerUri,
				this.authorizationUri,
				this.tokenUri,
				this.userInfoUri,
				this.jwkSetUri,
				this.scopes,
				this.userIdAttribute,
				this.emailAttribute,
				this.nameAttribute,
				this.autoCreateUsers,
				this.createdAt,
				now
		);
	}

	private static String nonBlankOr(String value, String fallback) {
		return (value != null && !value.isBlank()) ? value : fallback;
	}

	@Override
	public String toString() {
		return "IdentityProvider["
				+ "id=" + this.id
				+ ", realmId=" + this.realmId
				+ ", providerType=" + this.providerType
				+ ", presetKey=" + this.presetKey
				+ ", protocol=" + this.protocol
				+ ", alias=" + this.alias
				+ ", displayName=" + this.displayName
				+ ", enabled=" + this.enabled
				+ ", clientId=" + this.clientId
				+ ", encryptedClientSecret=[REDACTED]"
				+ ", issuerUri=" + this.issuerUri
				+ ", authorizationUri=" + this.authorizationUri
				+ ", tokenUri=" + this.tokenUri
				+ ", userInfoUri=" + this.userInfoUri
				+ ", scopes=" + this.scopes
				+ ", autoCreateUsers=" + this.autoCreateUsers
				+ ", createdAt=" + this.createdAt
				+ ", updatedAt=" + this.updatedAt
				+ ']';
	}

}
