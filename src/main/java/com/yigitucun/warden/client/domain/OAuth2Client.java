package com.yigitucun.warden.client.domain;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
import org.springframework.data.annotation.ReadOnlyProperty;
import org.springframework.data.relational.core.mapping.Column;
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
		boolean includeGroupsClaim,
		int accessTokenTtlSeconds,
		int refreshTokenTtlSeconds,
		boolean enabled,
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
		@ReadOnlyProperty @Column("claim_templates") String claimTemplatesJson,
		Instant createdAt,
		Instant updatedAt
) {

	public static final int DEFAULT_ACCESS_TOKEN_TTL_SECONDS = 900;
	public static final int DEFAULT_REFRESH_TOKEN_TTL_SECONDS = 2_592_000;
	public static final int MAX_DESCRIPTION_LENGTH = 140;

	public static final String AUTH_METHOD_NONE = "none";
	public static final String AUTH_METHOD_CLIENT_SECRET_BASIC = "client_secret_basic";
	public static final String AUTH_METHOD_CLIENT_SECRET_POST = "client_secret_post";
	public static final String AUTH_METHOD_PRIVATE_KEY_JWT = "private_key_jwt";
	public static final String AUTH_METHOD_TLS_CLIENT_AUTH = "tls_client_auth";
	public static final String AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH = "self_signed_tls_client_auth";

	@PersistenceCreator
	public OAuth2Client {
		authenticationMethods = authenticationMethods == null ? List.of() : List.copyOf(authenticationMethods);
		grantTypes = grantTypes == null ? List.of() : List.copyOf(grantTypes);
		redirectUris = redirectUris == null ? List.of() : List.copyOf(redirectUris);
		postLogoutRedirectUris = postLogoutRedirectUris == null ? List.of() : List.copyOf(postLogoutRedirectUris);
		scopes = scopes == null ? List.of() : List.copyOf(scopes);
		applicationType = applicationType == null ? OAuth2ApplicationType.GENERIC : applicationType;
		allowedWebOrigins = allowedWebOrigins == null ? List.of() : List.copyOf(allowedWebOrigins);
		loginExperience = loginExperience == null ? ClientLoginExperience.INDIVIDUALS : loginExperience;
		claimTemplatesJson = (claimTemplatesJson == null || claimTemplatesJson.isBlank())
				? ClaimTemplateCodec.EMPTY_RULES_JSON
				: claimTemplatesJson;
	}

	public OAuth2Client(
			UUID id,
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
			boolean includeGroupsClaim,
			int accessTokenTtlSeconds,
			int refreshTokenTtlSeconds,
			boolean enabled,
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
			Instant createdAt,
			Instant updatedAt
	) {
		this(
				id,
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
				includeGroupsClaim,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				enabled,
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
				ClaimTemplateCodec.EMPTY_RULES_JSON,
				createdAt,
				updatedAt
		);
	}

	public OAuth2Client(
			UUID id,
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
			boolean includeGroupsClaim,
			int accessTokenTtlSeconds,
			int refreshTokenTtlSeconds,
			boolean enabled,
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
			Instant createdAt,
			Instant updatedAt
	) {
		this(
				id,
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
				includeGroupsClaim,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				enabled,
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
				false,
				createdAt,
				updatedAt
		);
	}

	public OAuth2Client(
			UUID id,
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
			boolean includeGroupsClaim,
			int accessTokenTtlSeconds,
			int refreshTokenTtlSeconds,
			boolean enabled,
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
			Instant createdAt,
			Instant updatedAt
	) {
		this(
				id,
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
				includeGroupsClaim,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				enabled,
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
				false,
				createdAt,
				updatedAt
		);
	}

	public OAuth2Client(
			UUID id,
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
			boolean includeGroupsClaim,
			int accessTokenTtlSeconds,
			int refreshTokenTtlSeconds,
			boolean enabled,
			Instant createdAt,
			Instant updatedAt
	) {
		this(
				id,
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
				includeGroupsClaim,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				enabled,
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
				null,
				createdAt,
				updatedAt
		);
	}

	public OAuth2Client(
			UUID id,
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
		this(
				id,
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
				false,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				enabled,
				createdAt,
				updatedAt
		);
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
		return create(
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
				false,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				now
		);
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
			boolean includeGroupsClaim,
			int accessTokenTtlSeconds,
			int refreshTokenTtlSeconds,
			Instant now
	) {
		return create(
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
				now
		);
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
				includeGroupsClaim,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				true,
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
				null,
				now,
				now
		);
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
				includeGroupsClaim,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				true,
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
				false,
				now,
				now
		);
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
			Instant now
	) {
		return create(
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
				false,
				now
		);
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
				includeGroupsClaim,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				true,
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
				now,
				now
		);
	}

	public List<ClaimTemplateRule> claimTemplates() {
		return ClaimTemplateCodec.fromJson(this.claimTemplatesJson);
	}

	public boolean isPublic() {
		return this.authenticationMethods.contains(AUTH_METHOD_NONE);
	}

	public boolean usesClientSecret() {
		return this.authenticationMethods.contains(AUTH_METHOD_CLIENT_SECRET_BASIC)
				|| this.authenticationMethods.contains(AUTH_METHOD_CLIENT_SECRET_POST);
	}

	public boolean usesPrivateKeyJwt() {
		return this.authenticationMethods.contains(AUTH_METHOD_PRIVATE_KEY_JWT);
	}

	public boolean usesTlsClientAuth() {
		return this.authenticationMethods.contains(AUTH_METHOD_TLS_CLIENT_AUTH);
	}

	public boolean usesSelfSignedTlsClientAuth() {
		return this.authenticationMethods.contains(AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH);
	}

	public boolean usesMtls() {
		return usesTlsClientAuth() || usesSelfSignedTlsClientAuth();
	}

	public String primaryAuthenticationMethod() {
		return this.authenticationMethods.isEmpty() ? AUTH_METHOD_NONE : this.authenticationMethods.getFirst();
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
		return withSettings(
				clientName,
				clientSecretHash,
				authenticationMethods,
				grantTypes,
				redirectUris,
				postLogoutRedirectUris,
				scopes,
				requirePkce,
				requireConsent,
				this.includeGroupsClaim,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				this.applicationType,
				this.firstParty,
				this.description,
				this.allowedWebOrigins,
				this.applicationLoginUri,
				this.nonVerifiableCallbackOverride,
				this.jwkSetUrl,
				this.tokenEndpointAuthSigningAlg,
				this.x509CertificateSubjectDn,
				now
		);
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
			boolean includeGroupsClaim,
			int accessTokenTtlSeconds,
			int refreshTokenTtlSeconds,
			Instant now
	) {
		return withSettings(
				clientName,
				clientSecretHash,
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
				this.applicationType,
				this.firstParty,
				this.description,
				this.allowedWebOrigins,
				this.applicationLoginUri,
				this.nonVerifiableCallbackOverride,
				this.jwkSetUrl,
				this.tokenEndpointAuthSigningAlg,
				this.x509CertificateSubjectDn,
				now
		);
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
			Instant now
	) {
		return withSettings(
				clientName,
				clientSecretHash,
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
				this.iosTeamId,
				this.iosBundleId,
				this.androidPackageName,
				this.androidSha256Fingerprints,
				now
		);
	}

	public boolean supportsClientCredentials() {
		return this.grantTypes.contains("client_credentials");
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
			Instant now
	) {
		return withSettings(
				clientName,
				clientSecretHash,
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
				this.loginExperience,
				this.allowAnyOrgM2m,
				this.showOrgPrompt,
				now
		);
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
			Instant now
	) {
		return withSettings(
				clientName,
				clientSecretHash,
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
				this.backchannelLogoutUri,
				this.backchannelLogoutSessionRequired,
				now
		);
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
				includeGroupsClaim,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				this.enabled,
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
				this.claimTemplatesJson,
				this.createdAt,
				now
		);
	}

	public OAuth2Client withClaimTemplates(String claimTemplatesJson, Instant now) {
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
				this.includeGroupsClaim,
				this.accessTokenTtlSeconds,
				this.refreshTokenTtlSeconds,
				this.enabled,
				this.applicationType,
				this.firstParty,
				this.description,
				this.allowedWebOrigins,
				this.applicationLoginUri,
				this.nonVerifiableCallbackOverride,
				this.jwkSetUrl,
				this.tokenEndpointAuthSigningAlg,
				this.x509CertificateSubjectDn,
				this.iosTeamId,
				this.iosBundleId,
				this.androidPackageName,
				this.androidSha256Fingerprints,
				this.loginExperience,
				this.allowAnyOrgM2m,
				this.showOrgPrompt,
				this.backchannelLogoutUri,
				this.backchannelLogoutSessionRequired,
				claimTemplatesJson,
				this.createdAt,
				now
		);
	}

	public OAuth2Client withAllowAnyOrgM2m(boolean allowAnyOrgM2m, Instant now) {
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
				this.includeGroupsClaim,
				this.accessTokenTtlSeconds,
				this.refreshTokenTtlSeconds,
				this.enabled,
				this.applicationType,
				this.firstParty,
				this.description,
				this.allowedWebOrigins,
				this.applicationLoginUri,
				this.nonVerifiableCallbackOverride,
				this.jwkSetUrl,
				this.tokenEndpointAuthSigningAlg,
				this.x509CertificateSubjectDn,
				this.iosTeamId,
				this.iosBundleId,
				this.androidPackageName,
				this.androidSha256Fingerprints,
				this.loginExperience,
				allowAnyOrgM2m,
				this.showOrgPrompt,
				this.backchannelLogoutUri,
				this.backchannelLogoutSessionRequired,
				this.claimTemplatesJson,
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
				this.includeGroupsClaim,
				this.accessTokenTtlSeconds,
				this.refreshTokenTtlSeconds,
				this.enabled,
				this.applicationType,
				this.firstParty,
				this.description,
				this.allowedWebOrigins,
				this.applicationLoginUri,
				this.nonVerifiableCallbackOverride,
				this.jwkSetUrl,
				this.tokenEndpointAuthSigningAlg,
				this.x509CertificateSubjectDn,
				this.iosTeamId,
				this.iosBundleId,
				this.androidPackageName,
				this.androidSha256Fingerprints,
				this.loginExperience,
				this.allowAnyOrgM2m,
				this.showOrgPrompt,
				this.backchannelLogoutUri,
				this.backchannelLogoutSessionRequired,
				this.claimTemplatesJson,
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
				this.includeGroupsClaim,
				this.accessTokenTtlSeconds,
				this.refreshTokenTtlSeconds,
				enabled,
				this.applicationType,
				this.firstParty,
				this.description,
				this.allowedWebOrigins,
				this.applicationLoginUri,
				this.nonVerifiableCallbackOverride,
				this.jwkSetUrl,
				this.tokenEndpointAuthSigningAlg,
				this.x509CertificateSubjectDn,
				this.iosTeamId,
				this.iosBundleId,
				this.androidPackageName,
				this.androidSha256Fingerprints,
				this.loginExperience,
				this.allowAnyOrgM2m,
				this.showOrgPrompt,
				this.backchannelLogoutUri,
				this.backchannelLogoutSessionRequired,
				this.claimTemplatesJson,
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
				+ ", applicationType=" + applicationType
				+ ", firstParty=" + firstParty
				+ ", authenticationMethods=" + authenticationMethods
				+ ", grantTypes=" + grantTypes
				+ ", redirectUris=" + redirectUris
				+ ", postLogoutRedirectUris=" + postLogoutRedirectUris
				+ ", allowedWebOrigins=" + allowedWebOrigins
				+ ", applicationLoginUri=" + applicationLoginUri
				+ ", nonVerifiableCallbackOverride=" + nonVerifiableCallbackOverride
				+ ", jwkSetUrl=" + jwkSetUrl
				+ ", tokenEndpointAuthSigningAlg=" + tokenEndpointAuthSigningAlg
				+ ", x509CertificateSubjectDn=" + x509CertificateSubjectDn
				+ ", iosTeamId=" + iosTeamId
				+ ", iosBundleId=" + iosBundleId
				+ ", androidPackageName=" + androidPackageName
				+ ", androidSha256Fingerprints=" + androidSha256Fingerprints
				+ ", loginExperience=" + loginExperience
				+ ", allowAnyOrgM2m=" + allowAnyOrgM2m
				+ ", showOrgPrompt=" + showOrgPrompt
				+ ", backchannelLogoutUri=" + backchannelLogoutUri
				+ ", backchannelLogoutSessionRequired=" + backchannelLogoutSessionRequired
				+ ", scopes=" + scopes
				+ ", requirePkce=" + requirePkce
				+ ", requireConsent=" + requireConsent
				+ ", includeGroupsClaim=" + includeGroupsClaim
				+ ", accessTokenTtlSeconds=" + accessTokenTtlSeconds
				+ ", refreshTokenTtlSeconds=" + refreshTokenTtlSeconds
				+ ", enabled=" + enabled
				+ ", createdAt=" + createdAt
				+ ", updatedAt=" + updatedAt
				+ "]";
	}

}
