package com.yigitucun.warden.client.application;

import java.util.List;

import com.yigitucun.warden.client.domain.ClaimTemplateRule;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;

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
		String x509CertificateSubjectDn,
		String iosTeamId,
		String iosBundleId,
		String androidPackageName,
		String androidSha256Fingerprints,
		ClientLoginExperience loginExperience,
		boolean allowAnyOrgM2m,
		boolean showOrgPrompt,
		String backchannelLogoutUri,
		boolean backchannelLogoutSessionRequired,
		List<ClaimTemplateRule> claimTemplates
) {

	public OAuth2ClientSettings {
		applicationType = applicationType == null ? OAuth2ApplicationType.GENERIC : applicationType;
		allowedWebOrigins = allowedWebOrigins == null ? List.of() : List.copyOf(allowedWebOrigins);
		loginExperience = loginExperience == null ? ClientLoginExperience.INDIVIDUALS : loginExperience;
		claimTemplates = claimTemplates == null ? List.of() : List.copyOf(claimTemplates);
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
			int refreshTokenTtlSeconds,
			OAuth2ApplicationType applicationType,
			boolean firstParty,
			String description,
			List<String> allowedWebOrigins,
			String applicationLoginUri,
			Boolean nonVerifiableCallbackOverride,
			String jwkSetUrl,
			String tokenEndpointAuthSigningAlg,
			String x509CertificateSubjectDn,
			String iosTeamId,
			String iosBundleId,
			String androidPackageName,
			String androidSha256Fingerprints,
			ClientLoginExperience loginExperience,
			boolean allowAnyOrgM2m,
			boolean showOrgPrompt,
			String backchannelLogoutUri,
			boolean backchannelLogoutSessionRequired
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
				applicationType,
				firstParty,
				description,
				allowedWebOrigins,
				applicationLoginUri,
				nonVerifiableCallbackOverride,
				jwkSetUrl,
				tokenEndpointAuthSigningAlg,
				x509CertificateSubjectDn,
				iosTeamId,
				iosBundleId,
				androidPackageName,
				androidSha256Fingerprints,
				loginExperience,
				allowAnyOrgM2m,
				showOrgPrompt,
				backchannelLogoutUri,
				backchannelLogoutSessionRequired,
				List.of()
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
			String x509CertificateSubjectDn,
			String iosTeamId,
			String iosBundleId,
			String androidPackageName,
			String androidSha256Fingerprints,
			ClientLoginExperience loginExperience,
			boolean allowAnyOrgM2m,
			boolean showOrgPrompt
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
				applicationType,
				firstParty,
				description,
				allowedWebOrigins,
				applicationLoginUri,
				nonVerifiableCallbackOverride,
				jwkSetUrl,
				tokenEndpointAuthSigningAlg,
				x509CertificateSubjectDn,
				iosTeamId,
				iosBundleId,
				androidPackageName,
				androidSha256Fingerprints,
				loginExperience,
				allowAnyOrgM2m,
				showOrgPrompt,
				null,
				false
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
			String x509CertificateSubjectDn,
			String iosTeamId,
			String iosBundleId,
			String androidPackageName,
			String androidSha256Fingerprints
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
				applicationType,
				firstParty,
				description,
				allowedWebOrigins,
				applicationLoginUri,
				nonVerifiableCallbackOverride,
				jwkSetUrl,
				tokenEndpointAuthSigningAlg,
				x509CertificateSubjectDn,
				iosTeamId,
				iosBundleId,
				androidPackageName,
				androidSha256Fingerprints,
				ClientLoginExperience.INDIVIDUALS,
				false,
				false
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
				applicationType,
				firstParty,
				description,
				allowedWebOrigins,
				applicationLoginUri,
				nonVerifiableCallbackOverride,
				jwkSetUrl,
				tokenEndpointAuthSigningAlg,
				x509CertificateSubjectDn,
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

	public static OAuth2ClientSettings presetFor(
			String clientName,
			OAuth2ApplicationType applicationType,
			boolean firstParty
	) {
		OAuth2ApplicationType resolvedType = applicationType != null ? applicationType : OAuth2ApplicationType.GENERIC;
		boolean requireConsent = !firstParty;
		return switch (resolvedType) {
			case SPA, NATIVE -> new OAuth2ClientSettings(
					clientName,
					List.of(OAuth2ClientService.AUTH_METHOD_NONE),
					List.of(
							OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE,
							OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN
					),
					List.of(),
					List.of(),
					List.of("openid", "profile", "email"),
					true,
					requireConsent,
					false,
					OAuth2Client.DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
					OAuth2Client.DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
					resolvedType,
					firstParty,
					null,
					List.of(),
					null,
					null,
					null,
					null,
					null,
					null,
					null,
					null,
					null
			);
			case M2M -> new OAuth2ClientSettings(
					clientName,
					List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
					List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
					List.of(),
					List.of(),
					List.of(),
					false,
					requireConsent,
					false,
					OAuth2Client.DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
					OAuth2Client.DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
					resolvedType,
					firstParty,
					null,
					List.of(),
					null,
					null,
					null,
					null,
					null,
					null,
					null,
					null,
					null
			);
			case REGULAR_WEB, GENERIC -> new OAuth2ClientSettings(
					clientName,
					List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
					List.of(
							OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE,
							OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN
					),
					List.of(),
					List.of(),
					List.of("openid", "profile", "email"),
					true,
					requireConsent,
					false,
					OAuth2Client.DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
					OAuth2Client.DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
					resolvedType,
					firstParty,
					null,
					List.of(),
					null,
					null,
					null,
					null,
					null,
					null,
					null,
					null,
					null
			);
		};
	}

}
