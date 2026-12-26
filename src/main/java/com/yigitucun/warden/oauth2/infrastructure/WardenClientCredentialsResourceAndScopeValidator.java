package com.yigitucun.warden.oauth2.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Consumer;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.resourceserver.application.InvalidResourceTargetException;
import com.yigitucun.warden.resourceserver.application.ResourceServerService;
import com.yigitucun.warden.resourceserver.application.ValidatedResourceTarget;
import com.yigitucun.warden.resourceserver.domain.ApiAccessChannel;
import org.jspecify.annotations.Nullable;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationValidator;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

final class WardenClientCredentialsResourceAndScopeValidator
		implements Consumer<OAuth2ClientCredentialsAuthenticationContext> {

	private final ResourceServerService resourceServerService;
	private final @Nullable OAuth2ClientService clientService;
	private final @Nullable OrganizationLookup organizationLookup;

	WardenClientCredentialsResourceAndScopeValidator(ResourceServerService resourceServerService) {
		this(resourceServerService, null, null);
	}

	WardenClientCredentialsResourceAndScopeValidator(
			ResourceServerService resourceServerService,
			@Nullable OAuth2ClientService clientService,
			@Nullable OrganizationLookup organizationLookup
	) {
		this.resourceServerService = resourceServerService;
		this.clientService = clientService;
		this.organizationLookup = organizationLookup;
	}

	@Override
	public void accept(OAuth2ClientCredentialsAuthenticationContext context) {
		OAuth2ClientCredentialsAuthenticationToken token = context.getAuthentication();
		RegisteredClient registeredClient = context.getRegisteredClient();

		validateAndBindOrganization(token, registeredClient);

		List<String> requestedResources;
		try {
			requestedResources = ResourceIndicatorSupport.extractResources(token.getAdditionalParameters());
		}
		catch (InvalidResourceTargetException ex) {
			throw new OAuth2AuthenticationException(ResourceIndicatorSupport.invalidTargetError(ex.getMessage()));
		}

		if (requestedResources.isEmpty()) {
			OAuth2ClientCredentialsAuthenticationValidator.DEFAULT_SCOPE_VALIDATOR.accept(context);
			return;
		}

		ValidatedResourceTarget target;
		try {
			UUID realmId = ResourceIndicatorSupport.requireRealmId();
			UUID clientId = ResourceIndicatorSupport.parseClientUuid(registeredClient);
			target = this.resourceServerService.validateAuthorizationTarget(
					realmId,
					clientId,
					ApiAccessChannel.CLIENT_M2M,
					requestedResources
			);
		}
		catch (InvalidResourceTargetException ex) {
			throw new OAuth2AuthenticationException(ResourceIndicatorSupport.invalidTargetError(ex.getMessage()));
		}

		if (!ResourceIndicatorSupport.validateScopes(
				token.getScopes(),
				registeredClient.getScopes(),
				target.allowedApiScopes(),
				false
		)) {
			throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_SCOPE);
		}

		ResourceGrantContext.set(new ResourceGrantContext.ResolvedResourceGrant(
				target.audiences(),
				target.minAccessTokenTtlSeconds()
		));
	}

	private void validateAndBindOrganization(
			OAuth2ClientCredentialsAuthenticationToken token,
			RegisteredClient registeredClient
	) {
		Optional<String> orgIdentifierOpt;
		try {
			orgIdentifierOpt = OrganizationParameterSupport.extractOrganization(token.getAdditionalParameters());
		}
		catch (OrganizationParameterSupport.InvalidOrganizationParameterException ex) {
			throw new OAuth2AuthenticationException(OrganizationParameterSupport.invalidRequestError(ex.getMessage()));
		}
		if (orgIdentifierOpt.isEmpty()) {
			return;
		}
		if (this.clientService == null || this.organizationLookup == null) {
			throw new OAuth2AuthenticationException(
					OrganizationParameterSupport.invalidRequestError("Organization scoping is not available"));
		}

		UUID realmId;
		UUID clientUuid;
		try {
			realmId = ResourceIndicatorSupport.requireRealmId();
			clientUuid = ResourceIndicatorSupport.parseClientUuid(registeredClient);
		}
		catch (InvalidResourceTargetException ex) {
			throw new OAuth2AuthenticationException(OrganizationParameterSupport.invalidRequestError(ex.getMessage()));
		}

		OAuth2Client client = this.clientService.findById(realmId, clientUuid)
				.filter(OAuth2Client::enabled)
				.orElseThrow(() -> new OAuth2AuthenticationException(
						OrganizationParameterSupport.invalidRequestError("Client is not available")));

		Organization org = this.organizationLookup.findByIdentifier(realmId, orgIdentifierOpt.get())
				.orElseThrow(() -> new OAuth2AuthenticationException(
						OrganizationParameterSupport.invalidRequestError("Organization is not available")));

		if (!this.organizationLookup.isM2mClientAuthorized(realmId, org.id(), client)) {
			throw new OAuth2AuthenticationException(
					OrganizationParameterSupport.accessDeniedError(
							"Client is not authorized for this organization"));
		}

		OrganizationGrantContext.set(new OrganizationGrantContext.ResolvedOrganizationGrant(
				org.id(),
				org.publicId(),
				org.name(),
				List.of()
		));
	}

}
