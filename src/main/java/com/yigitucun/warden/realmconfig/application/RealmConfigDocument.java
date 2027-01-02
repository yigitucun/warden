package com.yigitucun.warden.realmconfig.application;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.branding.domain.BrandingTextOverrides;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record RealmConfigDocument(
		int formatVersion,
		Instant exportedAt,
		RealmConfig realm
) {

	public static final int CURRENT_FORMAT_VERSION = 1;

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record RealmConfig(
			String slug,
			String displayName,
			Boolean enabled,
			SecurityPolicyConfig securityPolicy,
			SelfServiceConfig selfService,
			BrandingConfig branding,
			ForwardAuthConfig forwardAuth,
			List<RoleConfig> roles,
			List<GroupConfig> groups,
			List<ClientConfig> clients,
			List<IdentityProviderConfig> identityProviders,
			SmtpConfig smtp,
			List<ResourceServerConfig> resourceServers,
			BotDetectionConfig botDetection,
			List<OrganizationConfig> organizations,
			List<PermissionConfig> permissions,
			AttackProtectionConfig attackProtection,
			List<AccessRuleConfig> accessRules,
			List<EmailTemplateConfig> emailTemplates,
			List<WebhookConfig> webhooks
	) {

		public RealmConfig {
			roles = roles == null ? List.of() : List.copyOf(roles);
			groups = groups == null ? List.of() : List.copyOf(groups);
			clients = clients == null ? List.of() : List.copyOf(clients);
			identityProviders = identityProviders == null ? List.of() : List.copyOf(identityProviders);
			resourceServers = resourceServers == null ? List.of() : List.copyOf(resourceServers);
			organizations = organizations == null ? List.of() : List.copyOf(organizations);
			permissions = permissions == null ? List.of() : List.copyOf(permissions);
			accessRules = accessRules == null ? List.of() : List.copyOf(accessRules);
			emailTemplates = emailTemplates == null ? List.of() : List.copyOf(emailTemplates);
			webhooks = webhooks == null ? List.of() : List.copyOf(webhooks);
		}

		public RealmConfig(
				String slug,
				String displayName,
				Boolean enabled,
				SecurityPolicyConfig securityPolicy,
				SelfServiceConfig selfService,
				BrandingConfig branding,
				ForwardAuthConfig forwardAuth,
				List<RoleConfig> roles,
				List<GroupConfig> groups,
				List<ClientConfig> clients,
				List<IdentityProviderConfig> identityProviders,
				SmtpConfig smtp,
				List<ResourceServerConfig> resourceServers,
				BotDetectionConfig botDetection,
				List<OrganizationConfig> organizations,
				List<PermissionConfig> permissions
		) {
			this(
					slug,
					displayName,
					enabled,
					securityPolicy,
					selfService,
					branding,
					forwardAuth,
					roles,
					groups,
					clients,
					identityProviders,
					smtp,
					resourceServers,
					botDetection,
					organizations,
					permissions,
					null,
					List.of(),
					List.of(),
					List.of()
			);
		}

		public RealmConfig(
				String slug,
				String displayName,
				Boolean enabled,
				SecurityPolicyConfig securityPolicy,
				SelfServiceConfig selfService,
				BrandingConfig branding,
				ForwardAuthConfig forwardAuth,
				List<RoleConfig> roles,
				List<GroupConfig> groups,
				List<ClientConfig> clients,
				List<IdentityProviderConfig> identityProviders,
				SmtpConfig smtp,
				List<ResourceServerConfig> resourceServers,
				BotDetectionConfig botDetection,
				List<OrganizationConfig> organizations
		) {
			this(
					slug,
					displayName,
					enabled,
					securityPolicy,
					selfService,
					branding,
					forwardAuth,
					roles,
					groups,
					clients,
					identityProviders,
					smtp,
					resourceServers,
					botDetection,
					organizations,
					List.of()
			);
		}

		public RealmConfig(
				String slug,
				String displayName,
				Boolean enabled,
				SecurityPolicyConfig securityPolicy,
				SelfServiceConfig selfService,
				BrandingConfig branding,
				ForwardAuthConfig forwardAuth,
				List<RoleConfig> roles,
				List<GroupConfig> groups,
				List<ClientConfig> clients,
				List<IdentityProviderConfig> identityProviders,
				SmtpConfig smtp,
				List<ResourceServerConfig> resourceServers,
				BotDetectionConfig botDetection
		) {
			this(
					slug,
					displayName,
					enabled,
					securityPolicy,
					selfService,
					branding,
					forwardAuth,
					roles,
					groups,
					clients,
					identityProviders,
					smtp,
					resourceServers,
					botDetection,
					List.of()
			);
		}

		public RealmConfig(
				String slug,
				String displayName,
				Boolean enabled,
				SecurityPolicyConfig securityPolicy,
				SelfServiceConfig selfService,
				BrandingConfig branding,
				ForwardAuthConfig forwardAuth,
				List<RoleConfig> roles,
				List<GroupConfig> groups,
				List<ClientConfig> clients,
				List<IdentityProviderConfig> identityProviders,
				SmtpConfig smtp,
				List<ResourceServerConfig> resourceServers
		) {
			this(
					slug,
					displayName,
					enabled,
					securityPolicy,
					selfService,
					branding,
					forwardAuth,
					roles,
					groups,
					clients,
					identityProviders,
					smtp,
					resourceServers,
					null
			);
		}

		public RealmConfig(
				String slug,
				String displayName,
				Boolean enabled,
				SecurityPolicyConfig securityPolicy,
				SelfServiceConfig selfService,
				BrandingConfig branding,
				ForwardAuthConfig forwardAuth,
				List<RoleConfig> roles,
				List<GroupConfig> groups,
				List<ClientConfig> clients,
				List<IdentityProviderConfig> identityProviders,
				SmtpConfig smtp
		) {
			this(
					slug,
					displayName,
					enabled,
					securityPolicy,
					selfService,
					branding,
					forwardAuth,
					roles,
					groups,
					clients,
					identityProviders,
					smtp,
					List.of()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record SecurityPolicyConfig(
			int passwordMinLength,
			boolean passwordRequireUppercase,
			boolean passwordRequireLowercase,
			boolean passwordRequireDigit,
			boolean passwordRequireSpecial,
			boolean bruteForceEnabled,
			int maxLoginFailures,
			int lockoutDurationSeconds,
			boolean mfaRequired,
			Boolean passkeysEnabled,
			Boolean requireNonVerifiableCallbackConfirmation,
			Boolean emailMfaEnabled,
			Integer emailMfaCodeLength,
			Integer emailMfaCodeLifetimeMinutes,
			String mfaPolicy,
			String subFormat,
			Boolean totpMfaEnabled,
			Boolean recoveryCodesEnabled,
			Boolean webauthnMfaEnabled,
			Boolean trustedDeviceEnabled,
			Integer trustedDeviceTtlDays,
			Integer passwordHistoryCount,
			Integer deviceCodeTtlSeconds,
			Integer devicePollingIntervalSeconds
	) {

		public SecurityPolicyConfig(
				int passwordMinLength,
				boolean passwordRequireUppercase,
				boolean passwordRequireLowercase,
				boolean passwordRequireDigit,
				boolean passwordRequireSpecial,
				boolean bruteForceEnabled,
				int maxLoginFailures,
				int lockoutDurationSeconds,
				boolean mfaRequired,
				Boolean passkeysEnabled,
				Boolean requireNonVerifiableCallbackConfirmation,
				Boolean emailMfaEnabled,
				Integer emailMfaCodeLength,
				Integer emailMfaCodeLifetimeMinutes,
				String mfaPolicy,
				String subFormat,
				Boolean totpMfaEnabled,
				Boolean recoveryCodesEnabled,
				Boolean webauthnMfaEnabled,
				Boolean trustedDeviceEnabled,
				Integer trustedDeviceTtlDays,
				Integer passwordHistoryCount
		) {
			this(
					passwordMinLength,
					passwordRequireUppercase,
					passwordRequireLowercase,
					passwordRequireDigit,
					passwordRequireSpecial,
					bruteForceEnabled,
					maxLoginFailures,
					lockoutDurationSeconds,
					mfaRequired,
					passkeysEnabled,
					requireNonVerifiableCallbackConfirmation,
					emailMfaEnabled,
					emailMfaCodeLength,
					emailMfaCodeLifetimeMinutes,
					mfaPolicy,
					subFormat,
					totpMfaEnabled,
					recoveryCodesEnabled,
					webauthnMfaEnabled,
					trustedDeviceEnabled,
					trustedDeviceTtlDays,
					passwordHistoryCount,
					null,
					null
			);
		}

		public SecurityPolicyConfig(
				int passwordMinLength,
				boolean passwordRequireUppercase,
				boolean passwordRequireLowercase,
				boolean passwordRequireDigit,
				boolean passwordRequireSpecial,
				boolean bruteForceEnabled,
				int maxLoginFailures,
				int lockoutDurationSeconds,
				boolean mfaRequired,
				Boolean passkeysEnabled,
				Boolean requireNonVerifiableCallbackConfirmation,
				Boolean emailMfaEnabled,
				Integer emailMfaCodeLength,
				Integer emailMfaCodeLifetimeMinutes,
				String mfaPolicy,
				String subFormat
		) {
			this(
					passwordMinLength,
					passwordRequireUppercase,
					passwordRequireLowercase,
					passwordRequireDigit,
					passwordRequireSpecial,
					bruteForceEnabled,
					maxLoginFailures,
					lockoutDurationSeconds,
					mfaRequired,
					passkeysEnabled,
					requireNonVerifiableCallbackConfirmation,
					emailMfaEnabled,
					emailMfaCodeLength,
					emailMfaCodeLifetimeMinutes,
					mfaPolicy,
					subFormat,
					null,
					null,
					null,
					null,
					null,
					null
			);
		}

		public SecurityPolicyConfig(
				int passwordMinLength,
				boolean passwordRequireUppercase,
				boolean passwordRequireLowercase,
				boolean passwordRequireDigit,
				boolean passwordRequireSpecial,
				boolean bruteForceEnabled,
				int maxLoginFailures,
				int lockoutDurationSeconds,
				boolean mfaRequired,
				Boolean passkeysEnabled,
				Boolean requireNonVerifiableCallbackConfirmation,
				Boolean emailMfaEnabled,
				Integer emailMfaCodeLength,
				Integer emailMfaCodeLifetimeMinutes,
				String mfaPolicy
		) {
			this(
					passwordMinLength,
					passwordRequireUppercase,
					passwordRequireLowercase,
					passwordRequireDigit,
					passwordRequireSpecial,
					bruteForceEnabled,
					maxLoginFailures,
					lockoutDurationSeconds,
					mfaRequired,
					passkeysEnabled,
					requireNonVerifiableCallbackConfirmation,
					emailMfaEnabled,
					emailMfaCodeLength,
					emailMfaCodeLifetimeMinutes,
					mfaPolicy,
					null,
					null,
					null,
					null,
					null,
					null,
					null
			);
		}

		public SecurityPolicyConfig(
				int passwordMinLength,
				boolean passwordRequireUppercase,
				boolean passwordRequireLowercase,
				boolean passwordRequireDigit,
				boolean passwordRequireSpecial,
				boolean bruteForceEnabled,
				int maxLoginFailures,
				int lockoutDurationSeconds,
				boolean mfaRequired,
				Boolean passkeysEnabled,
				Boolean requireNonVerifiableCallbackConfirmation
		) {
			this(
					passwordMinLength,
					passwordRequireUppercase,
					passwordRequireLowercase,
					passwordRequireDigit,
					passwordRequireSpecial,
					bruteForceEnabled,
					maxLoginFailures,
					lockoutDurationSeconds,
					mfaRequired,
					passkeysEnabled,
					requireNonVerifiableCallbackConfirmation,
					null,
					null,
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

		public SecurityPolicyConfig(
				int passwordMinLength,
				boolean passwordRequireUppercase,
				boolean passwordRequireLowercase,
				boolean passwordRequireDigit,
				boolean passwordRequireSpecial,
				boolean bruteForceEnabled,
				int maxLoginFailures,
				int lockoutDurationSeconds,
				boolean mfaRequired
		) {
			this(
					passwordMinLength,
					passwordRequireUppercase,
					passwordRequireLowercase,
					passwordRequireDigit,
					passwordRequireSpecial,
					bruteForceEnabled,
					maxLoginFailures,
					lockoutDurationSeconds,
					mfaRequired,
					null,
					null,
					null,
					null,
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

		public SecurityPolicyConfig(
				int passwordMinLength,
				boolean passwordRequireUppercase,
				boolean passwordRequireLowercase,
				boolean passwordRequireDigit,
				boolean passwordRequireSpecial,
				boolean bruteForceEnabled,
				int maxLoginFailures,
				int lockoutDurationSeconds,
				boolean mfaRequired,
				Boolean passkeysEnabled
		) {
			this(
					passwordMinLength,
					passwordRequireUppercase,
					passwordRequireLowercase,
					passwordRequireDigit,
					passwordRequireSpecial,
					bruteForceEnabled,
					maxLoginFailures,
					lockoutDurationSeconds,
					mfaRequired,
					passkeysEnabled,
					null,
					null,
					null,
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

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record SelfServiceConfig(
			boolean registrationEnabled,
			boolean emailVerificationRequired,
			boolean passwordResetEnabled,
			String accessMode,
			Boolean allowlistEnabled,
			Boolean emailVerificationLinkEnabled,
			Boolean emailVerificationCodeEnabled,
			Boolean passwordlessEmailOtpEnabled,
			Boolean passwordlessMagicLinkEnabled,
			String accountLinkingMode,
			Boolean allowSelfServiceAccountLinking,
			Boolean homeRealmDiscoveryEnabled
	) {

		public SelfServiceConfig(
				boolean registrationEnabled,
				boolean emailVerificationRequired,
				boolean passwordResetEnabled,
				String accessMode,
				Boolean allowlistEnabled,
				Boolean emailVerificationLinkEnabled,
				Boolean emailVerificationCodeEnabled,
				Boolean passwordlessEmailOtpEnabled,
				Boolean passwordlessMagicLinkEnabled,
				String accountLinkingMode,
				Boolean allowSelfServiceAccountLinking
		) {
			this(
					registrationEnabled,
					emailVerificationRequired,
					passwordResetEnabled,
					accessMode,
					allowlistEnabled,
					emailVerificationLinkEnabled,
					emailVerificationCodeEnabled,
					passwordlessEmailOtpEnabled,
					passwordlessMagicLinkEnabled,
					accountLinkingMode,
					allowSelfServiceAccountLinking,
					null
			);
		}

		public SelfServiceConfig(
				boolean registrationEnabled,
				boolean emailVerificationRequired,
				boolean passwordResetEnabled,
				String accessMode,
				Boolean allowlistEnabled,
				Boolean emailVerificationLinkEnabled,
				Boolean emailVerificationCodeEnabled,
				Boolean passwordlessEmailOtpEnabled,
				Boolean passwordlessMagicLinkEnabled
		) {
			this(
					registrationEnabled,
					emailVerificationRequired,
					passwordResetEnabled,
					accessMode,
					allowlistEnabled,
					emailVerificationLinkEnabled,
					emailVerificationCodeEnabled,
					passwordlessEmailOtpEnabled,
					passwordlessMagicLinkEnabled,
					null,
					null,
					null
			);
		}

		public SelfServiceConfig(
				boolean registrationEnabled,
				boolean emailVerificationRequired,
				boolean passwordResetEnabled,
				String accessMode,
				Boolean allowlistEnabled
		) {
			this(
					registrationEnabled,
					emailVerificationRequired,
					passwordResetEnabled,
					accessMode,
					allowlistEnabled,
					null,
					null,
					null,
					null,
					null,
					null,
					null
			);
		}

		public SelfServiceConfig(
				boolean registrationEnabled,
				boolean emailVerificationRequired,
				boolean passwordResetEnabled
		) {
			this(registrationEnabled, emailVerificationRequired, passwordResetEnabled, null, null, null, null, null, null, null, null, null);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record BrandingConfig(
			String displayName,
			String logoUrl,
			String logoDarkUrl,
			String faviconUrl,
			String primaryColorLight,
			String primaryColorDark,
			String pageBgLight,
			String pageBgDark,
			String cardBgLight,
			String cardBgDark,
			String borderRadius,
			String supportUrl,
			String privacyUrl,
			String termsUrl,
			String footerText,
			BrandingThemeConfig themeConfig,
			BrandingTextOverrides textOverrides
	) {

		public BrandingConfig(
				String displayName,
				String logoUrl,
				String logoDarkUrl,
				String faviconUrl,
				String primaryColorLight,
				String primaryColorDark,
				String pageBgLight,
				String pageBgDark,
				String cardBgLight,
				String cardBgDark,
				String borderRadius,
				String supportUrl,
				String privacyUrl,
				String termsUrl,
				String footerText
		) {
			this(
					displayName,
					logoUrl,
					logoDarkUrl,
					faviconUrl,
					primaryColorLight,
					primaryColorDark,
					pageBgLight,
					pageBgDark,
					cardBgLight,
					cardBgDark,
					borderRadius,
					supportUrl,
					privacyUrl,
					termsUrl,
					footerText,
					null,
					null
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ForwardAuthConfig(
			boolean enabled,
			List<String> allowedHosts
	) {

		public ForwardAuthConfig {
			allowedHosts = allowedHosts == null ? List.of() : List.copyOf(allowedHosts);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record PermissionConfig(
			String name,
			String description
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record RoleConfig(
			String name,
			String description,
			List<String> permissions
	) {

		public RoleConfig {
			permissions = permissions == null ? List.of() : List.copyOf(permissions);
		}

		public RoleConfig(String name, String description) {
			this(name, description, List.of());
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record GroupConfig(
			String name,
			String description,
			List<String> roles
	) {

		public GroupConfig {
			roles = roles == null ? List.of() : List.copyOf(roles);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ClientConfig(
			String clientId,
			String clientName,
			Boolean enabled,
			String clientSecret,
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
			String applicationType,
			Boolean firstParty,
			String description,
			List<String> allowedWebOrigins,
			String applicationLoginUri,
			Boolean nonVerifiableCallbackOverride,
			String jwkSetUrl,
			String tokenEndpointAuthSigningAlg,
			String x509CertificateSubjectDn,
			List<ClientApiAccessConfig> apiAccess,
			ClientConnectionsConfig connections,
			String iosTeamId,
			String iosBundleId,
			String androidPackageName,
			List<String> androidSha256Fingerprints,
			String loginExperience,
			Boolean allowAnyOrgM2m,
			Boolean showOrgPrompt,
			String backchannelLogoutUri,
			Boolean backchannelLogoutSessionRequired,
			List<ClaimTemplateConfig> claimTemplates
	) {

		public ClientConfig {
			authenticationMethods = authenticationMethods == null ? List.of() : List.copyOf(authenticationMethods);
			grantTypes = grantTypes == null ? List.of() : List.copyOf(grantTypes);
			redirectUris = redirectUris == null ? List.of() : List.copyOf(redirectUris);
			postLogoutRedirectUris = postLogoutRedirectUris == null ? List.of() : List.copyOf(postLogoutRedirectUris);
			scopes = scopes == null ? List.of() : List.copyOf(scopes);
			allowedWebOrigins = allowedWebOrigins == null ? List.of() : List.copyOf(allowedWebOrigins);
			apiAccess = apiAccess == null ? List.of() : List.copyOf(apiAccess);
			androidSha256Fingerprints = (androidSha256Fingerprints == null || androidSha256Fingerprints.isEmpty())
					? null
					: List.copyOf(androidSha256Fingerprints);
			claimTemplates = claimTemplates == null ? List.of() : List.copyOf(claimTemplates);
		}

		public ClientConfig(
				String clientId,
				String clientName,
				Boolean enabled,
				String clientSecret,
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
				String applicationType,
				Boolean firstParty,
				String description,
				List<String> allowedWebOrigins,
				String applicationLoginUri,
				Boolean nonVerifiableCallbackOverride,
				String jwkSetUrl,
				String tokenEndpointAuthSigningAlg,
				String x509CertificateSubjectDn,
				List<ClientApiAccessConfig> apiAccess,
				ClientConnectionsConfig connections,
				String iosTeamId,
				String iosBundleId,
				String androidPackageName,
				List<String> androidSha256Fingerprints,
				String loginExperience,
				Boolean allowAnyOrgM2m,
				Boolean showOrgPrompt,
				String backchannelLogoutUri,
				Boolean backchannelLogoutSessionRequired
		) {
			this(
					clientId,
					clientName,
					enabled,
					clientSecret,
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
					apiAccess,
					connections,
					iosTeamId,
					iosBundleId,
					androidPackageName,
					androidSha256Fingerprints,
					loginExperience,
					allowAnyOrgM2m,
					showOrgPrompt,
					backchannelLogoutUri,
					backchannelLogoutSessionRequired,
					null
			);
		}

		public ClientConfig(
				String clientId,
				String clientName,
				Boolean enabled,
				String clientSecret,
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
				String applicationType,
				Boolean firstParty,
				String description,
				List<String> allowedWebOrigins,
				String applicationLoginUri,
				Boolean nonVerifiableCallbackOverride,
				String jwkSetUrl,
				String tokenEndpointAuthSigningAlg,
				String x509CertificateSubjectDn,
				List<ClientApiAccessConfig> apiAccess,
				ClientConnectionsConfig connections,
				String iosTeamId,
				String iosBundleId,
				String androidPackageName,
				List<String> androidSha256Fingerprints,
				String loginExperience,
				Boolean allowAnyOrgM2m,
				Boolean showOrgPrompt
		) {
			this(
					clientId,
					clientName,
					enabled,
					clientSecret,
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
					apiAccess,
					connections,
					iosTeamId,
					iosBundleId,
					androidPackageName,
					androidSha256Fingerprints,
					loginExperience,
					allowAnyOrgM2m,
					showOrgPrompt,
					null,
					null
			);
		}

		public ClientConfig(
				String clientId,
				String clientName,
				Boolean enabled,
				String clientSecret,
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
				String applicationType,
				Boolean firstParty,
				String description,
				List<String> allowedWebOrigins,
				String applicationLoginUri,
				Boolean nonVerifiableCallbackOverride,
				String jwkSetUrl,
				String tokenEndpointAuthSigningAlg,
				String x509CertificateSubjectDn,
				List<ClientApiAccessConfig> apiAccess,
				ClientConnectionsConfig connections,
				String iosTeamId,
				String iosBundleId,
				String androidPackageName,
				List<String> androidSha256Fingerprints
		) {
			this(
					clientId,
					clientName,
					enabled,
					clientSecret,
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
					apiAccess,
					connections,
					iosTeamId,
					iosBundleId,
					androidPackageName,
					androidSha256Fingerprints,
					null,
					null,
					null
			);
		}

		public ClientConfig(
				String clientId,
				String clientName,
				Boolean enabled,
				String clientSecret,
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
				String applicationType,
				Boolean firstParty,
				String description,
				List<String> allowedWebOrigins,
				String applicationLoginUri,
				Boolean nonVerifiableCallbackOverride,
				String jwkSetUrl,
				String tokenEndpointAuthSigningAlg,
				String x509CertificateSubjectDn,
				List<ClientApiAccessConfig> apiAccess,
				ClientConnectionsConfig connections
		) {
			this(
					clientId,
					clientName,
					enabled,
					clientSecret,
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
					apiAccess,
					connections,
					null,
					null,
					null,
					null
			);
		}

		public ClientConfig(
				String clientId,
				String clientName,
				Boolean enabled,
				String clientSecret,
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
				String applicationType,
				Boolean firstParty,
				String description,
				List<String> allowedWebOrigins,
				String applicationLoginUri,
				Boolean nonVerifiableCallbackOverride,
				String jwkSetUrl,
				String tokenEndpointAuthSigningAlg,
				String x509CertificateSubjectDn,
				List<ClientApiAccessConfig> apiAccess
		) {
			this(
					clientId,
					clientName,
					enabled,
					clientSecret,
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
					apiAccess,
					null
			);
		}

		public ClientConfig(
				String clientId,
				String clientName,
				Boolean enabled,
				String clientSecret,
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
				String applicationType,
				Boolean firstParty,
				String description,
				List<String> allowedWebOrigins,
				String applicationLoginUri,
				Boolean nonVerifiableCallbackOverride,
				String jwkSetUrl,
				String tokenEndpointAuthSigningAlg,
				String x509CertificateSubjectDn
		) {
			this(
					clientId,
					clientName,
					enabled,
					clientSecret,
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
					List.of()
			);
		}

		public ClientConfig(
				String clientId,
				String clientName,
				Boolean enabled,
				String clientSecret,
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
					clientId,
					clientName,
					enabled,
					clientSecret,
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
					null,
					null,
					null,
					List.of(),
					null,
					null,
					null,
					null,
					null
			);
		}

		@Override
		public String toString() {
			return "ClientConfig[clientId=" + this.clientId
					+ ", clientName=" + this.clientName
					+ ", enabled=" + this.enabled
					+ ", clientSecret=" + (this.clientSecret != null ? "[REDACTED]" : "null")
					+ "]";
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record IdentityProviderConfig(
			String alias,
			String preset,
			String displayName,
			Boolean enabled,
			String clientId,
			String clientSecret,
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

		@Override
		public String toString() {
			return "IdentityProviderConfig[alias=" + this.alias
					+ ", preset=" + this.preset
					+ ", clientId=" + this.clientId
					+ ", clientSecret=" + (this.clientSecret != null ? "[REDACTED]" : "null")
					+ "]";
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ResourceServerConfig(
			String identifier,
			String name,
			String description,
			Integer accessTokenTtlSeconds,
			Boolean enabled,
			List<ResourceServerScopeConfig> scopes
	) {

		public ResourceServerConfig {
			scopes = scopes == null ? List.of() : List.copyOf(scopes);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ResourceServerScopeConfig(
			String name,
			String description
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ClientApiAccessConfig(
			String resourceIdentifier,
			String channel,
			boolean enabled,
			List<String> allowedScopes
	) {

		public ClientApiAccessConfig {
			allowedScopes = allowedScopes == null ? List.of() : List.copyOf(allowedScopes);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ClaimTemplateConfig(
			String claimName,
			String source,
			String path,
			Object staticValue,
			String target
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ClientConnectionsConfig(
			Boolean passwordEnabled,
			Boolean passkeyEnabled,
			List<String> disabledIdentityProviders
	) {

		public ClientConnectionsConfig {
			disabledIdentityProviders = disabledIdentityProviders == null
					? List.of()
					: List.copyOf(disabledIdentityProviders);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationConfig(
			String name,
			String displayName,
			String logoUrl,
			String primaryColor,
			String pageBackgroundColor,
			String thirdPartyAccessPolicy,
			Boolean perAppAccessEnabled,
			Map<String, String> metadata,
			List<OrganizationRoleConfig> roles,
			List<OrganizationGroupConfig> groups,
			List<OrganizationConnectionConfig> connections,
			List<String> applications,
			List<String> m2mClients,
			List<OrganizationDomainConfig> domains
	) {

		public OrganizationConfig {
			metadata = (metadata == null || metadata.isEmpty()) ? null : Map.copyOf(new LinkedHashMap<>(metadata));
			roles = roles == null ? List.of() : List.copyOf(roles);
			groups = groups == null ? List.of() : List.copyOf(groups);
			connections = connections == null ? List.of() : List.copyOf(connections);
			applications = applications == null ? List.of() : List.copyOf(applications);
			m2mClients = m2mClients == null ? List.of() : List.copyOf(m2mClients);
			domains = domains == null ? List.of() : List.copyOf(domains);
		}

		public OrganizationConfig(
				String name,
				String displayName,
				String logoUrl,
				String primaryColor,
				String pageBackgroundColor,
				String thirdPartyAccessPolicy,
				Boolean perAppAccessEnabled,
				Map<String, String> metadata,
				List<OrganizationRoleConfig> roles,
				List<OrganizationGroupConfig> groups,
				List<OrganizationConnectionConfig> connections,
				List<String> applications,
				List<String> m2mClients
		) {
			this(
					name,
					displayName,
					logoUrl,
					primaryColor,
					pageBackgroundColor,
					thirdPartyAccessPolicy,
					perAppAccessEnabled,
					metadata,
					roles,
					groups,
					connections,
					applications,
					m2mClients,
					List.of()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationDomainConfig(
			String domain,
			Boolean discoveryEnabled
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationRoleConfig(
			String name,
			String description
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationGroupConfig(
			String name,
			List<String> roles
	) {

		public OrganizationGroupConfig {
			roles = roles == null ? List.of() : List.copyOf(roles);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationConnectionConfig(
			String type,
			String alias,
			Boolean enabled
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record BruteForceConfig(
			Boolean enabled,
			Boolean useCustom,
			Integer maxFailedAttempts,
			Integer failureWindowSeconds,
			Integer lockoutDurationSeconds,
			String allowlist
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record SuspiciousIpThrottlingConfig(
			Boolean enabled,
			String mode,
			Boolean useCustom,
			Integer distinctUsernamesThreshold,
			Integer maxFailedAttempts,
			Integer windowSeconds,
			Integer blockDurationSeconds,
			String allowlist
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record BreachedPasswordsConfig(
			Boolean enabled,
			String action,
			Boolean protectSignup,
			Boolean protectPasswordReset,
			Boolean protectPasswordChange,
			Integer timeoutMs,
			Boolean failOpen
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record SignupProtectionConfig(
			Boolean blockDisposableEmails,
			Boolean blockEmailSubaddresses,
			Boolean preventUserEnumeration
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record AttackProtectionConfig(
			BruteForceConfig bruteForce,
			SuspiciousIpThrottlingConfig suspiciousIpThrottling,
			BreachedPasswordsConfig breachedPasswords,
			BotDetectionConfig botDetection,
			SignupProtectionConfig signupProtection
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record AccessRuleConfig(
			String ruleType,
			String matchType,
			String value,
			String reason
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record EmailTemplateConfig(
			String templateKey,
			Boolean enabled,
			String fromAddress,
			String subject,
			String bodyHtml,
			String bodyText,
			String redirectUrl,
			Integer urlLifetimeSeconds
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record WebhookConfig(
			String name,
			String targetUrl,
			Boolean enabled,
			List<String> eventTypes,
			String secret
	) {

		public WebhookConfig {
			eventTypes = eventTypes == null ? List.of() : List.copyOf(eventTypes);
		}

		@Override
		public String toString() {
			return "WebhookConfig[name=" + this.name
					+ ", targetUrl=" + this.targetUrl
					+ ", enabled=" + this.enabled
					+ ", eventTypes=" + this.eventTypes
					+ ", secret=" + (this.secret != null ? "[REDACTED]" : "null")
					+ "]";
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record BotDetectionConfig(
			boolean enabled,
			String provider,
			String siteKey,
			String secretKey,
			String ipAllowlist,
			String loginPolicy,
			String signupPolicy,
			String passwordResetPolicy,
			int failureThreshold,
			boolean failOpen,
			Integer altchaDifficulty,
			Integer altchaChallengeTtlSeconds
	) {

		@Override
		public String toString() {
			return "BotDetectionConfig[enabled=" + this.enabled
					+ ", provider=" + this.provider
					+ ", siteKey=" + this.siteKey
					+ ", secretKey=" + (this.secretKey != null ? "[REDACTED]" : "null")
					+ "]";
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record SmtpConfig(
			boolean enabled,
			String providerType,
			String providerRegion,
			String providerDomain,
			String apiKey,
			String host,
			int port,
			String username,
			String password,
			String fromAddress,
			String fromName,
			boolean starttlsEnabled,
			boolean sslEnabled
	) {

		public SmtpConfig(
				boolean enabled,
				String host,
				int port,
				String username,
				String password,
				String fromAddress,
				String fromName,
				boolean starttlsEnabled,
				boolean sslEnabled
		) {
			this(enabled, "SMTP", null, null, null, host, port, username, password, fromAddress, fromName, starttlsEnabled, sslEnabled);
		}

		@Override
		public String toString() {
			return "SmtpConfig[enabled=" + this.enabled
					+ ", providerType=" + this.providerType
					+ ", providerRegion=" + this.providerRegion
					+ ", providerDomain=" + this.providerDomain
					+ ", apiKey=" + (this.apiKey != null ? "[REDACTED]" : "null")
					+ ", host=" + this.host
					+ ", port=" + this.port
					+ ", username=" + this.username
					+ ", password=" + (this.password != null ? "[REDACTED]" : "null")
					+ "]";
		}

	}

}
