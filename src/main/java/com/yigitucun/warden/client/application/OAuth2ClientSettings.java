package com.yigitucun.warden.client.application;

import java.util.List;

import com.yigitucun.warden.client.domain.OAuth2ApplicationType;

public record OAuth2ClientSettings(
		String clientName,
		List<String> authenticationMethods,
		List<String> grantTypes,
		List<String> redirectUris,
		List<String> postLogoutRedirectUris,
		List<String> scopes,
		boolean requirePkce,
		boolean requireConsent,
		boolean includeGroupsClaim,
		int accessTokenTtlSeconds,
		int refreshTokenTtlSeconds,
		OAuth2ApplicationType applicationType,
		boolean firstParty,
		String description,
		List<String> allowedWebOrigins,
		String applicationLoginUri,
		Boolean nonVerifiableCallbackOverride,
		String jwkSetUrl,
		String tokenEndpointAuthSigningAlg,
		String x509CertificateSubjectDn
) {

	public OAuth2ClientSettings {
		applicationType = applicationType == null ? OAuth2ApplicationType.GENERIC : applicationType;
		allowedWebOrigins = allowedWebOrigins == null ? List.of() : List.copyOf(allowedWebOrigins);
	}

	public OAuth2ClientSettings(
			String clientName,
			List<String> authenticationMethods,
			List<String> grantTypes,
			List<String> redirectUris,
			List<String> postLogoutRedirectUris,
			List<String> scopes,
			boolean requirePkce,
			boolean requireConsent,
			boolean includeGroupsClaim,
			int accessTokenTtlSeconds,
			int refreshTokenTtlSeconds
	) {
		this(
				clientName,
				authenticationMethods,
				grantTypes,
				redirectUris,
				postLogoutRedirectUris,
				scopes,
				requirePkce,
				requireConsent,
				includeGroupsClaim,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				OAuth2ApplicationType.GENERIC,
				true,
				null,
				List.of(),
				null,
				null,
				null,
				null,
				null
		);
	}

	public OAuth2ClientSettings(
			String clientName,
			List<String> authenticationMethods,
			List<String> grantTypes,
			List<String> redirectUris,
			List<String> postLogoutRedirectUris,
			List<String> scopes,
			boolean requirePkce,
			boolean requireConsent,
			int accessTokenTtlSeconds,
			int refreshTokenTtlSeconds
	) {
		this(
				clientName,
				authenticationMethods,
				grantTypes,
				redirectUris,
				postLogoutRedirectUris,
				scopes,
				requirePkce,
				requireConsent,
				false,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds
		);
	}

}
