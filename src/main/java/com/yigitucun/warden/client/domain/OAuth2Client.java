package com.yigitucun.warden.client.domain;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

@Table("oauth2_clients")
public record OAuth2Client(
		@Id UUID id,
		UUID realmId,
		String clientId,
		String clientSecretHash,
		String clientName,
		List<String> authenticationMethods,
		List<String> grantTypes,
		List<String> redirectUris,
		List<String> postLogoutRedirectUris,
		List<String> scopes,
		boolean requirePkce,
		boolean requireConsent,
		int accessTokenTtlSeconds,
		int refreshTokenTtlSeconds,
		boolean enabled,
		Instant createdAt,
		Instant updatedAt
) {

	public static final int DEFAULT_ACCESS_TOKEN_TTL_SECONDS = 900;
	public static final int DEFAULT_REFRESH_TOKEN_TTL_SECONDS = 2_592_000;

	public OAuth2Client {
		authenticationMethods = authenticationMethods == null ? List.of() : List.copyOf(authenticationMethods);
		grantTypes = grantTypes == null ? List.of() : List.copyOf(grantTypes);
		redirectUris = redirectUris == null ? List.of() : List.copyOf(redirectUris);
		postLogoutRedirectUris = postLogoutRedirectUris == null ? List.of() : List.copyOf(postLogoutRedirectUris);
		scopes = scopes == null ? List.of() : List.copyOf(scopes);
	}

	public static OAuth2Client create(
			UUID realmId,
			String clientId,
			String clientSecretHash,
			String clientName,
			List<String> authenticationMethods,
			List<String> grantTypes,
			List<String> redirectUris,
			List<String> postLogoutRedirectUris,
			List<String> scopes,
			boolean requirePkce,
			boolean requireConsent,
			int accessTokenTtlSeconds,
			int refreshTokenTtlSeconds,
			Instant now
	) {
		return new OAuth2Client(
				null,
				realmId,
				clientId,
				clientSecretHash,
				clientName,
				authenticationMethods,
				grantTypes,
				redirectUris,
				postLogoutRedirectUris,
				scopes,
				requirePkce,
				requireConsent,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				true,
				now,
				now
		);
	}

	public boolean isPublic() {
		return this.authenticationMethods.contains("none");
	}

	public OAuth2Client withSettings(
			String clientName,
			String clientSecretHash,
			List<String> authenticationMethods,
			List<String> grantTypes,
			List<String> redirectUris,
			List<String> postLogoutRedirectUris,
			List<String> scopes,
			boolean requirePkce,
			boolean requireConsent,
			int accessTokenTtlSeconds,
			int refreshTokenTtlSeconds,
			Instant now
	) {
		return new OAuth2Client(
				this.id,
				this.realmId,
				this.clientId,
				clientSecretHash,
				clientName,
				authenticationMethods,
				grantTypes,
				redirectUris,
				postLogoutRedirectUris,
				scopes,
				requirePkce,
				requireConsent,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				this.enabled,
				this.createdAt,
				now
		);
	}

	public OAuth2Client withClientSecretHash(String clientSecretHash, Instant now) {
		return new OAuth2Client(
				this.id,
				this.realmId,
				this.clientId,
				clientSecretHash,
				this.clientName,
				this.authenticationMethods,
				this.grantTypes,
				this.redirectUris,
				this.postLogoutRedirectUris,
				this.scopes,
				this.requirePkce,
				this.requireConsent,
				this.accessTokenTtlSeconds,
				this.refreshTokenTtlSeconds,
				this.enabled,
				this.createdAt,
				now
		);
	}

	public OAuth2Client withEnabled(boolean enabled, Instant now) {
		return new OAuth2Client(
				this.id,
				this.realmId,
				this.clientId,
				this.clientSecretHash,
				this.clientName,
				this.authenticationMethods,
				this.grantTypes,
				this.redirectUris,
				this.postLogoutRedirectUris,
				this.scopes,
				this.requirePkce,
				this.requireConsent,
				this.accessTokenTtlSeconds,
				this.refreshTokenTtlSeconds,
				enabled,
				this.createdAt,
				now
		);
	}

	@Override
	public String toString() {
		return "OAuth2Client[id=" + id
				+ ", realmId=" + realmId
				+ ", clientId=" + clientId
				+ ", clientSecretHash=" + (clientSecretHash != null ? "[REDACTED]" : "null")
				+ ", clientName=" + clientName
				+ ", authenticationMethods=" + authenticationMethods
				+ ", grantTypes=" + grantTypes
				+ ", redirectUris=" + redirectUris
				+ ", postLogoutRedirectUris=" + postLogoutRedirectUris
				+ ", scopes=" + scopes
				+ ", requirePkce=" + requirePkce
				+ ", requireConsent=" + requireConsent
				+ ", accessTokenTtlSeconds=" + accessTokenTtlSeconds
				+ ", refreshTokenTtlSeconds=" + refreshTokenTtlSeconds
				+ ", enabled=" + enabled
				+ ", createdAt=" + createdAt
				+ ", updatedAt=" + updatedAt
				+ "]";
	}

}
