package com.yigitucun.warden.api.web.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.client.application.ClientConnectionsView;
import com.yigitucun.warden.client.domain.ClaimTemplateRule;
import com.yigitucun.warden.client.domain.ClaimTemplateSource;
import com.yigitucun.warden.client.domain.ClaimTemplateTarget;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;

public final class ClientApiDtos {

	private ClientApiDtos() {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ClientResponse(
			String clientId,
			String clientName,
			boolean enabled,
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
			List<String> androidSha256Fingerprints,
			String loginExperience,
			Boolean allowAnyOrgM2m,
			Boolean showOrgPrompt,
			String backchannelLogoutUri,
			boolean backchannelLogoutSessionRequired,
			List<ClaimTemplateDto> claimTemplates,
			Instant createdAt,
			Instant updatedAt
	) {

		public ClientResponse {
			authenticationMethods = authenticationMethods == null ? List.of() : List.copyOf(authenticationMethods);
			grantTypes = grantTypes == null ? List.of() : List.copyOf(grantTypes);
			redirectUris = redirectUris == null ? List.of() : List.copyOf(redirectUris);
			postLogoutRedirectUris = postLogoutRedirectUris == null ? List.of() : List.copyOf(postLogoutRedirectUris);
			scopes = scopes == null ? List.of() : List.copyOf(scopes);
			allowedWebOrigins = allowedWebOrigins == null ? List.of() : List.copyOf(allowedWebOrigins);
			androidSha256Fingerprints = (androidSha256Fingerprints == null || androidSha256Fingerprints.isEmpty())
					? null
					: List.copyOf(androidSha256Fingerprints);
			loginExperience = (loginExperience == null || loginExperience.isBlank()) ? "INDIVIDUALS" : loginExperience;
			claimTemplates = claimTemplates == null ? List.of() : List.copyOf(claimTemplates);
		}

		public static ClientResponse from(OAuth2Client client) {
			List<String> fingerprints = (client.androidSha256Fingerprints() == null
					|| client.androidSha256Fingerprints().isBlank())
					? null
					: List.of(client.androidSha256Fingerprints().split("\\r?\\n"));
			return new ClientResponse(
					client.clientId(),
					client.clientName(),
					client.enabled(),
					client.authenticationMethods(),
					client.grantTypes(),
					client.redirectUris(),
					client.postLogoutRedirectUris(),
					client.scopes(),
					client.requirePkce(),
					client.requireConsent(),
					client.includeGroupsClaim(),
					client.accessTokenTtlSeconds(),
					client.refreshTokenTtlSeconds(),
					client.applicationType().name(),
					client.firstParty(),
					client.description(),
					client.allowedWebOrigins(),
					client.applicationLoginUri(),
					client.nonVerifiableCallbackOverride(),
					client.jwkSetUrl(),
					client.tokenEndpointAuthSigningAlg(),
					client.x509CertificateSubjectDn(),
					client.iosTeamId(),
					client.iosBundleId(),
					client.androidPackageName(),
					fingerprints,
					client.loginExperience().name(),
					client.allowAnyOrgM2m(),
					client.showOrgPrompt(),
					client.backchannelLogoutUri(),
					client.backchannelLogoutSessionRequired(),
					client.claimTemplates().stream().map(ClaimTemplateDto::from).toList(),
					client.createdAt(),
					client.updatedAt()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ClientCreatedResponse(
			String clientId,
			String clientName,
			boolean enabled,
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
			String backchannelLogoutUri,
			boolean backchannelLogoutSessionRequired,
			List<ClaimTemplateDto> claimTemplates,
			Instant createdAt,
			Instant updatedAt
	) {

		public ClientCreatedResponse {
			authenticationMethods = authenticationMethods == null ? List.of() : List.copyOf(authenticationMethods);
			grantTypes = grantTypes == null ? List.of() : List.copyOf(grantTypes);
			redirectUris = redirectUris == null ? List.of() : List.copyOf(redirectUris);
			postLogoutRedirectUris = postLogoutRedirectUris == null ? List.of() : List.copyOf(postLogoutRedirectUris);
			scopes = scopes == null ? List.of() : List.copyOf(scopes);
			claimTemplates = claimTemplates == null ? List.of() : List.copyOf(claimTemplates);
		}

		public static ClientCreatedResponse from(OAuth2Client client, String generatedSecret) {
			return new ClientCreatedResponse(
					client.clientId(),
					client.clientName(),
					client.enabled(),
					generatedSecret,
					client.authenticationMethods(),
					client.grantTypes(),
					client.redirectUris(),
					client.postLogoutRedirectUris(),
					client.scopes(),
					client.requirePkce(),
					client.requireConsent(),
					client.includeGroupsClaim(),
					client.accessTokenTtlSeconds(),
					client.refreshTokenTtlSeconds(),
					client.backchannelLogoutUri(),
					client.backchannelLogoutSessionRequired(),
					client.claimTemplates().stream().map(ClaimTemplateDto::from).toList(),
					client.createdAt(),
					client.updatedAt()
			);
		}

		@Override
		public String toString() {
			return "ClientCreatedResponse[clientId=" + this.clientId
					+ ", clientName=" + this.clientName
					+ ", enabled=" + this.enabled
					+ ", clientSecret=" + (this.clientSecret != null ? "[REDACTED]" : "null")
					+ "]";
		}

	}

	public record ClientSecretRotationResponse(
			String clientId,
			String clientSecret,
			Instant updatedAt
	) {

		@Override
		public String toString() {
			return "ClientSecretRotationResponse[clientId=" + this.clientId
					+ ", clientSecret=" + (this.clientSecret != null ? "[REDACTED]" : "null")
					+ ", updatedAt=" + this.updatedAt
					+ "]";
		}

	}

	public record CreateClientRequest(
			String clientId,
			String clientName,
			Boolean enabled,
			String clientSecret,
			List<String> authenticationMethods,
			List<String> grantTypes,
			List<String> redirectUris,
			List<String> postLogoutRedirectUris,
			List<String> scopes,
			Boolean requirePkce,
			Boolean requireConsent,
			Boolean includeGroupsClaim,
			Integer accessTokenTtlSeconds,
			Integer refreshTokenTtlSeconds,
			String applicationType,
			Boolean firstParty,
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
			List<String> androidSha256Fingerprints,
			String loginExperience,
			Boolean allowAnyOrgM2m,
			Boolean showOrgPrompt,
			String backchannelLogoutUri,
			Boolean backchannelLogoutSessionRequired,
			List<ClaimTemplateDto> claimTemplates
	) {

		public CreateClientRequest(
				String clientId,
				String clientName,
				Boolean enabled,
				String clientSecret,
				List<String> authenticationMethods,
				List<String> grantTypes,
				List<String> redirectUris,
				List<String> postLogoutRedirectUris,
				List<String> scopes,
				Boolean requirePkce,
				Boolean requireConsent,
				Boolean includeGroupsClaim,
				Integer accessTokenTtlSeconds,
				Integer refreshTokenTtlSeconds,
				String applicationType,
				Boolean firstParty,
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

		public CreateClientRequest(
				String clientId,
				String clientName,
				Boolean enabled,
				String clientSecret,
				List<String> authenticationMethods,
				List<String> grantTypes,
				List<String> redirectUris,
				List<String> postLogoutRedirectUris,
				List<String> scopes,
				Boolean requirePkce,
				Boolean requireConsent,
				Boolean includeGroupsClaim,
				Integer accessTokenTtlSeconds,
				Integer refreshTokenTtlSeconds,
				String applicationType,
				Boolean firstParty,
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

		public CreateClientRequest(
				String clientId,
				String clientName,
				Boolean enabled,
				String clientSecret,
				List<String> authenticationMethods,
				List<String> grantTypes,
				List<String> redirectUris,
				List<String> postLogoutRedirectUris,
				List<String> scopes,
				Boolean requirePkce,
				Boolean requireConsent,
				Boolean includeGroupsClaim,
				Integer accessTokenTtlSeconds,
				Integer refreshTokenTtlSeconds,
				String applicationType,
				Boolean firstParty,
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
					iosTeamId,
					iosBundleId,
					androidPackageName,
					androidSha256Fingerprints,
					null,
					null,
					null,
					null,
					null
			);
		}

		public CreateClientRequest(
				String clientId,
				String clientName,
				Boolean enabled,
				String clientSecret,
				List<String> authenticationMethods,
				List<String> grantTypes,
				List<String> redirectUris,
				List<String> postLogoutRedirectUris,
				List<String> scopes,
				Boolean requirePkce,
				Boolean requireConsent,
				Boolean includeGroupsClaim,
				Integer accessTokenTtlSeconds,
				Integer refreshTokenTtlSeconds,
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
					null,
					null,
					null,
					null
			);
		}

		public CreateClientRequest(
				String clientId,
				String clientName,
				Boolean enabled,
				String clientSecret,
				List<String> authenticationMethods,
				List<String> grantTypes,
				List<String> redirectUris,
				List<String> postLogoutRedirectUris,
				List<String> scopes,
				Boolean requirePkce,
				Boolean requireConsent,
				Boolean includeGroupsClaim,
				Integer accessTokenTtlSeconds,
				Integer refreshTokenTtlSeconds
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
					null,
					null,
					null,
					null,
					null,
					null
			);
		}

		@Override
		public String toString() {
			return "CreateClientRequest[clientId=" + this.clientId
					+ ", clientName=" + this.clientName
					+ ", clientSecret=" + (this.clientSecret != null ? "[REDACTED]" : "null")
					+ "]";
		}

	}

	public record PatchClientRequest(
			String clientName,
			Boolean enabled,
			String clientSecret,
			List<String> authenticationMethods,
			List<String> grantTypes,
			List<String> redirectUris,
			List<String> postLogoutRedirectUris,
			List<String> scopes,
			Boolean requirePkce,
			Boolean requireConsent,
			Boolean includeGroupsClaim,
			Integer accessTokenTtlSeconds,
			Integer refreshTokenTtlSeconds,
			String applicationType,
			Boolean firstParty,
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
			List<String> androidSha256Fingerprints,
			String loginExperience,
			Boolean allowAnyOrgM2m,
			Boolean showOrgPrompt,
			String backchannelLogoutUri,
			Boolean backchannelLogoutSessionRequired,
			List<ClaimTemplateDto> claimTemplates
	) {

		public PatchClientRequest(
				String clientName,
				Boolean enabled,
				String clientSecret,
				List<String> authenticationMethods,
				List<String> grantTypes,
				List<String> redirectUris,
				List<String> postLogoutRedirectUris,
				List<String> scopes,
				Boolean requirePkce,
				Boolean requireConsent,
				Boolean includeGroupsClaim,
				Integer accessTokenTtlSeconds,
				Integer refreshTokenTtlSeconds,
				String applicationType,
				Boolean firstParty,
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
				List<String> androidSha256Fingerprints,
				String loginExperience,
				Boolean allowAnyOrgM2m,
				Boolean showOrgPrompt,
				String backchannelLogoutUri,
				Boolean backchannelLogoutSessionRequired
		) {
			this(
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

		public PatchClientRequest(
				String clientName,
				Boolean enabled,
				String clientSecret,
				List<String> authenticationMethods,
				List<String> grantTypes,
				List<String> redirectUris,
				List<String> postLogoutRedirectUris,
				List<String> scopes,
				Boolean requirePkce,
				Boolean requireConsent,
				Boolean includeGroupsClaim,
				Integer accessTokenTtlSeconds,
				Integer refreshTokenTtlSeconds,
				String applicationType,
				Boolean firstParty,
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
				List<String> androidSha256Fingerprints,
				String loginExperience,
				Boolean allowAnyOrgM2m,
				Boolean showOrgPrompt
		) {
			this(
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

		public PatchClientRequest(
				String clientName,
				Boolean enabled,
				String clientSecret,
				List<String> authenticationMethods,
				List<String> grantTypes,
				List<String> redirectUris,
				List<String> postLogoutRedirectUris,
				List<String> scopes,
				Boolean requirePkce,
				Boolean requireConsent,
				Boolean includeGroupsClaim,
				Integer accessTokenTtlSeconds,
				Integer refreshTokenTtlSeconds,
				String applicationType,
				Boolean firstParty,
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
				List<String> androidSha256Fingerprints
		) {
			this(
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
					iosTeamId,
					iosBundleId,
					androidPackageName,
					androidSha256Fingerprints,
					null,
					null,
					null,
					null,
					null
			);
		}

		public PatchClientRequest(
				String clientName,
				Boolean enabled,
				String clientSecret,
				List<String> authenticationMethods,
				List<String> grantTypes,
				List<String> redirectUris,
				List<String> postLogoutRedirectUris,
				List<String> scopes,
				Boolean requirePkce,
				Boolean requireConsent,
				Boolean includeGroupsClaim,
				Integer accessTokenTtlSeconds,
				Integer refreshTokenTtlSeconds,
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
					null,
					null,
					null,
					null
			);
		}

		public PatchClientRequest(
				String clientName,
				Boolean enabled,
				String clientSecret,
				List<String> authenticationMethods,
				List<String> grantTypes,
				List<String> redirectUris,
				List<String> postLogoutRedirectUris,
				List<String> scopes,
				Boolean requirePkce,
				Boolean requireConsent,
				Boolean includeGroupsClaim,
				Integer accessTokenTtlSeconds,
				Integer refreshTokenTtlSeconds
		) {
			this(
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
					null,
					null,
					null,
					null,
					null,
					null
			);
		}

		@Override
		public String toString() {
			return "PatchClientRequest[clientName=" + this.clientName
					+ ", enabled=" + this.enabled
					+ ", clientSecret=" + (this.clientSecret != null ? "[REDACTED]" : "null")
					+ "]";
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ClientConnectionChannelResponse(
			boolean realmEnabled,
			boolean clientEnabled,
			boolean effectiveEnabled
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ClientIdentityProviderConnectionResponse(
			UUID id,
			String alias,
			String displayName,
			String providerType,
			boolean realmEnabled,
			boolean clientEnabled,
			boolean effectiveEnabled
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ClientConnectionsResponse(
			String clientId,
			ClientConnectionChannelResponse password,
			ClientConnectionChannelResponse passkey,
			List<ClientIdentityProviderConnectionResponse> identityProviders
	) {

		public ClientConnectionsResponse {
			identityProviders = identityProviders == null ? List.of() : List.copyOf(identityProviders);
		}

		public static ClientConnectionsResponse from(ClientConnectionsView view) {
			return new ClientConnectionsResponse(
					view.client().clientId(),
					new ClientConnectionChannelResponse(
							view.passwordRealmEnabled(),
							view.passwordClientEnabled(),
							view.passwordEffectiveEnabled()
					),
					new ClientConnectionChannelResponse(
							view.passkeyRealmEnabled(),
							view.passkeyClientEnabled(),
							view.passkeyEffectiveEnabled()
					),
					view.identityProviders().stream()
							.map(idp -> new ClientIdentityProviderConnectionResponse(
									idp.provider().id(),
									idp.provider().alias(),
									idp.provider().displayName(),
									idp.provider().providerType().name(),
									idp.realmEnabled(),
									idp.clientEnabled(),
									idp.effectiveEnabled()
							))
							.toList()
			);
		}

	}

	public record ClientIdentityProviderConnectionInput(
			UUID idpId,
			String alias,
			Boolean enabled
	) {
	}

	public record UpdateClientConnectionsRequest(
			Boolean passwordEnabled,
			Boolean passkeyEnabled,
			List<ClientIdentityProviderConnectionInput> identityProviders
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ClaimTemplateDto(
			String claimName,
			String source,
			String path,
			Object staticValue,
			String target
	) {

		public static ClaimTemplateDto from(ClaimTemplateRule rule) {
			return new ClaimTemplateDto(
					rule.claimName(),
					rule.source().name(),
					rule.path(),
					rule.staticValue(),
					rule.target().name()
			);
		}

		public ClaimTemplateRule toDomain() {
			return new ClaimTemplateRule(
					this.claimName,
					ClaimTemplateSource.parse(this.source),
					this.path,
					this.staticValue,
					ClaimTemplateTarget.parse(this.target)
			);
		}

	}

}
