package com.yigitucun.warden.admin.web;

import java.util.List;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;

public record AdminClientForm(
		String clientId,
		String clientName,
		boolean publicClient,
		List<String> authenticationMethods,
		List<String> grantTypes,
		String redirectUrisText,
		String postLogoutRedirectUrisText,
		String scopesText,
		boolean requirePkce,
		boolean requireConsent,
		boolean includeGroupsClaim,
		String accessTokenTtlSeconds,
		String refreshTokenTtlSeconds,
		String applicationType,
		boolean firstParty,
		String description,
		String allowedWebOriginsText,
		String applicationLoginUri,
		String nonVerifiableCallbackOverride,
		String jwkSetUrl,
		String tokenEndpointAuthSigningAlg,
		String x509CertificateSubjectDn,
		String iosTeamId,
		String iosBundleId,
		String androidPackageName,
		String androidSha256FingerprintsText,
		String loginExperience,
		boolean allowAnyOrgM2m,
		boolean showOrgPrompt,
		String backchannelLogoutUri,
		boolean backchannelLogoutSessionRequired
) {

	public AdminClientForm {
		authenticationMethods = authenticationMethods == null ? List.of() : List.copyOf(authenticationMethods);
		grantTypes = grantTypes == null ? List.of() : List.copyOf(grantTypes);
		applicationType = (applicationType == null || applicationType.isBlank())
				? OAuth2ApplicationType.GENERIC.name()
				: applicationType;
		description = description == null ? "" : description;
		allowedWebOriginsText = allowedWebOriginsText == null ? "" : allowedWebOriginsText;
		applicationLoginUri = applicationLoginUri == null ? "" : applicationLoginUri;
		nonVerifiableCallbackOverride = (nonVerifiableCallbackOverride == null || nonVerifiableCallbackOverride.isBlank())
				? "inherit"
				: nonVerifiableCallbackOverride;
		jwkSetUrl = jwkSetUrl == null ? "" : jwkSetUrl;
		tokenEndpointAuthSigningAlg = (tokenEndpointAuthSigningAlg == null || tokenEndpointAuthSigningAlg.isBlank())
				? "RS256"
				: tokenEndpointAuthSigningAlg;
		x509CertificateSubjectDn = x509CertificateSubjectDn == null ? "" : x509CertificateSubjectDn;
		iosTeamId = iosTeamId == null ? "" : iosTeamId;
		iosBundleId = iosBundleId == null ? "" : iosBundleId;
		androidPackageName = androidPackageName == null ? "" : androidPackageName;
		androidSha256FingerprintsText = androidSha256FingerprintsText == null ? "" : androidSha256FingerprintsText;
		loginExperience = (loginExperience == null || loginExperience.isBlank())
				? ClientLoginExperience.INDIVIDUALS.name()
				: loginExperience;
		backchannelLogoutUri = backchannelLogoutUri == null ? "" : backchannelLogoutUri;
	}

	public AdminClientForm(
			String clientId,
			String clientName,
			boolean publicClient,
			List<String> authenticationMethods,
			List<String> grantTypes,
			String redirectUrisText,
			String postLogoutRedirectUrisText,
			String scopesText,
			boolean requirePkce,
			boolean requireConsent,
			boolean includeGroupsClaim,
			String accessTokenTtlSeconds,
			String refreshTokenTtlSeconds,
			String applicationType,
			boolean firstParty,
			String description,
			String allowedWebOriginsText,
			String applicationLoginUri,
			String nonVerifiableCallbackOverride,
			String jwkSetUrl,
			String tokenEndpointAuthSigningAlg,
			String x509CertificateSubjectDn,
			String iosTeamId,
			String iosBundleId,
			String androidPackageName,
			String androidSha256FingerprintsText,
			String loginExperience,
			boolean allowAnyOrgM2m,
			boolean showOrgPrompt
	) {
		this(
				clientId,
				clientName,
				publicClient,
				authenticationMethods,
				grantTypes,
				redirectUrisText,
				postLogoutRedirectUrisText,
				scopesText,
				requirePkce,
				requireConsent,
				includeGroupsClaim,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				applicationType,
				firstParty,
				description,
				allowedWebOriginsText,
				applicationLoginUri,
				nonVerifiableCallbackOverride,
				jwkSetUrl,
				tokenEndpointAuthSigningAlg,
				x509CertificateSubjectDn,
				iosTeamId,
				iosBundleId,
				androidPackageName,
				androidSha256FingerprintsText,
				loginExperience,
				allowAnyOrgM2m,
				showOrgPrompt,
				"",
				false
		);
	}

	public AdminClientForm(
			String clientId,
			String clientName,
			boolean publicClient,
			List<String> authenticationMethods,
			List<String> grantTypes,
			String redirectUrisText,
			String postLogoutRedirectUrisText,
			String scopesText,
			boolean requirePkce,
			boolean requireConsent,
			boolean includeGroupsClaim,
			String accessTokenTtlSeconds,
			String refreshTokenTtlSeconds,
			String applicationType,
			boolean firstParty,
			String description,
			String allowedWebOriginsText,
			String applicationLoginUri,
			String nonVerifiableCallbackOverride,
			String jwkSetUrl,
			String tokenEndpointAuthSigningAlg,
			String x509CertificateSubjectDn,
			String iosTeamId,
			String iosBundleId,
			String androidPackageName,
			String androidSha256FingerprintsText
	) {
		this(
				clientId,
				clientName,
				publicClient,
				authenticationMethods,
				grantTypes,
				redirectUrisText,
				postLogoutRedirectUrisText,
				scopesText,
				requirePkce,
				requireConsent,
				includeGroupsClaim,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				applicationType,
				firstParty,
				description,
				allowedWebOriginsText,
				applicationLoginUri,
				nonVerifiableCallbackOverride,
				jwkSetUrl,
				tokenEndpointAuthSigningAlg,
				x509CertificateSubjectDn,
				iosTeamId,
				iosBundleId,
				androidPackageName,
				androidSha256FingerprintsText,
				ClientLoginExperience.INDIVIDUALS.name(),
				false,
				false
		);
	}

	public AdminClientForm(
			String clientId,
			String clientName,
			boolean publicClient,
			List<String> authenticationMethods,
			List<String> grantTypes,
			String redirectUrisText,
			String postLogoutRedirectUrisText,
			String scopesText,
			boolean requirePkce,
			boolean requireConsent,
			boolean includeGroupsClaim,
			String accessTokenTtlSeconds,
			String refreshTokenTtlSeconds,
			String applicationType,
			boolean firstParty,
			String description,
			String allowedWebOriginsText,
			String applicationLoginUri,
			String nonVerifiableCallbackOverride,
			String jwkSetUrl,
			String tokenEndpointAuthSigningAlg,
			String x509CertificateSubjectDn
	) {
		this(
				clientId,
				clientName,
				publicClient,
				authenticationMethods,
				grantTypes,
				redirectUrisText,
				postLogoutRedirectUrisText,
				scopesText,
				requirePkce,
				requireConsent,
				includeGroupsClaim,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				applicationType,
				firstParty,
				description,
				allowedWebOriginsText,
				applicationLoginUri,
				nonVerifiableCallbackOverride,
				jwkSetUrl,
				tokenEndpointAuthSigningAlg,
				x509CertificateSubjectDn,
				"",
				"",
				"",
				""
		);
	}

	public AdminClientForm(
			String clientId,
			String clientName,
			boolean publicClient,
			List<String> authenticationMethods,
			List<String> grantTypes,
			String redirectUrisText,
			String postLogoutRedirectUrisText,
			String scopesText,
			boolean requirePkce,
			boolean requireConsent,
			boolean includeGroupsClaim,
			String accessTokenTtlSeconds,
			String refreshTokenTtlSeconds
	) {
		this(
				clientId,
				clientName,
				publicClient,
				authenticationMethods,
				grantTypes,
				redirectUrisText,
				postLogoutRedirectUrisText,
				scopesText,
				requirePkce,
				requireConsent,
				includeGroupsClaim,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				OAuth2ApplicationType.GENERIC.name(),
				true,
				"",
				"",
				"",
				"inherit",
				"",
				"RS256",
				""
		);
	}

	public AdminClientForm(
			String clientId,
			String clientName,
			boolean publicClient,
			List<String> authenticationMethods,
			List<String> grantTypes,
			String redirectUrisText,
			String postLogoutRedirectUrisText,
			String scopesText,
			boolean requirePkce,
			boolean requireConsent,
			String accessTokenTtlSeconds,
			String refreshTokenTtlSeconds
	) {
		this(
				clientId,
				clientName,
				publicClient,
				authenticationMethods,
				grantTypes,
				redirectUrisText,
				postLogoutRedirectUrisText,
				scopesText,
				requirePkce,
				requireConsent,
				false,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds
		);
	}

	public static AdminClientForm defaults() {
		return new AdminClientForm(
				"",
				"",
				false,
				List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of(
						OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE,
						OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN
				),
				"",
				"",
				"openid profile email",
				true,
				false,
				false,
				String.valueOf(OAuth2Client.DEFAULT_ACCESS_TOKEN_TTL_SECONDS),
				String.valueOf(OAuth2Client.DEFAULT_REFRESH_TOKEN_TTL_SECONDS)
		);
	}

	public static AdminClientForm modalDefaults() {
		return new AdminClientForm(
				"",
				"",
				false,
				List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of(
						OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE,
						OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN
				),
				"",
				"",
				"openid profile email",
				true,
				false,
				false,
				String.valueOf(OAuth2Client.DEFAULT_ACCESS_TOKEN_TTL_SECONDS),
				String.valueOf(OAuth2Client.DEFAULT_REFRESH_TOKEN_TTL_SECONDS),
				OAuth2ApplicationType.REGULAR_WEB.name(),
				true,
				"",
				"",
				"",
				"inherit",
				"",
				"RS256",
				"",
				"",
				"",
				"",
				""
		);
	}

	public static AdminClientForm fromClient(OAuth2Client client) {
		String overrideValue = client.nonVerifiableCallbackOverride() == null
				? "inherit"
				: (client.nonVerifiableCallbackOverride() ? "true" : "false");
		return new AdminClientForm(
				client.clientId(),
				client.clientName(),
				client.isPublic(),
				client.authenticationMethods(),
				client.grantTypes(),
				String.join("\n", client.redirectUris()),
				String.join("\n", client.postLogoutRedirectUris()),
				String.join(" ", client.scopes()),
				client.requirePkce(),
				client.requireConsent(),
				client.includeGroupsClaim(),
				String.valueOf(client.accessTokenTtlSeconds()),
				String.valueOf(client.refreshTokenTtlSeconds()),
				client.applicationType().name(),
				client.firstParty(),
				client.description() != null ? client.description() : "",
				String.join("\n", client.allowedWebOrigins()),
				client.applicationLoginUri() != null ? client.applicationLoginUri() : "",
				overrideValue,
				client.jwkSetUrl() != null ? client.jwkSetUrl() : "",
				client.tokenEndpointAuthSigningAlg() != null ? client.tokenEndpointAuthSigningAlg() : "RS256",
				client.x509CertificateSubjectDn() != null ? client.x509CertificateSubjectDn() : "",
				client.iosTeamId() != null ? client.iosTeamId() : "",
				client.iosBundleId() != null ? client.iosBundleId() : "",
				client.androidPackageName() != null ? client.androidPackageName() : "",
				client.androidSha256Fingerprints() != null ? client.androidSha256Fingerprints() : "",
				client.loginExperience() != null ? client.loginExperience().name() : ClientLoginExperience.INDIVIDUALS.name(),
				client.allowAnyOrgM2m(),
				client.showOrgPrompt(),
				client.backchannelLogoutUri() != null ? client.backchannelLogoutUri() : "",
				client.backchannelLogoutSessionRequired()
		);
	}

	public boolean hasAuthMethod(String method) {
		return this.authenticationMethods.contains(method);
	}

	public boolean hasGrantType(String grantType) {
		return this.grantTypes.contains(grantType);
	}

	public String primaryAuthMethod() {
		return this.authenticationMethods.isEmpty()
				? OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC
				: this.authenticationMethods.getFirst();
	}

	public boolean hasAdvancedValues() {
		return (this.postLogoutRedirectUrisText != null && !this.postLogoutRedirectUrisText.isBlank())
				|| !this.allowedWebOriginsText.isBlank()
				|| !this.applicationLoginUri.isBlank()
				|| !"inherit".equalsIgnoreCase(this.nonVerifiableCallbackOverride)
				|| this.requireConsent
				|| this.includeGroupsClaim
				|| !String.valueOf(OAuth2Client.DEFAULT_ACCESS_TOKEN_TTL_SECONDS).equals(this.accessTokenTtlSeconds)
				|| !String.valueOf(OAuth2Client.DEFAULT_REFRESH_TOKEN_TTL_SECONDS).equals(this.refreshTokenTtlSeconds);
	}

	public Boolean parseNonVerifiableCallbackOverride() {
		if ("true".equalsIgnoreCase(this.nonVerifiableCallbackOverride)) {
			return Boolean.TRUE;
		}
		if ("false".equalsIgnoreCase(this.nonVerifiableCallbackOverride)) {
			return Boolean.FALSE;
		}
		return null;
	}

}
