package com.yigitucun.warden.oauth2.infrastructure;

import java.util.Optional;
import java.util.UUID;
import java.util.function.Consumer;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.resourceserver.application.InvalidResourceTargetException;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.util.StringUtils;

final class WardenAuthorizationCodeRequestOrganizationValidator
		implements Consumer<OAuth2AuthorizationCodeRequestAuthenticationContext> {

	private final OAuth2ClientService clientService;
	private final OrganizationLookup organizationLookup;

	WardenAuthorizationCodeRequestOrganizationValidator(
			OAuth2ClientService clientService,
			OrganizationLookup organizationLookup
	) {
		this.clientService = clientService;
		this.organizationLookup = organizationLookup;
	}

	@Override
	public void accept(OAuth2AuthorizationCodeRequestAuthenticationContext context) {
		OAuth2AuthorizationCodeRequestAuthenticationToken authRequest = context.getAuthentication();
		RegisteredClient registeredClient = context.getRegisteredClient();

		Optional<String> orgIdentifierOpt;
		try {
			orgIdentifierOpt = OrganizationParameterSupport.extractOrganization(authRequest.getAdditionalParameters());
		}
		catch (OrganizationParameterSupport.InvalidOrganizationParameterException ex) {
			throw createException(
					OrganizationParameterSupport.invalidRequestError(ex.getMessage()),
					authRequest,
					registeredClient
			);
		}

		UUID realmId;
		UUID clientUuid;
		try {
			realmId = ResourceIndicatorSupport.requireRealmId();
			clientUuid = ResourceIndicatorSupport.parseClientUuid(registeredClient);
		}
		catch (InvalidResourceTargetException ex) {
			throw createException(
					OrganizationParameterSupport.invalidRequestError(ex.getMessage()),
					authRequest,
					registeredClient
			);
		}

		OAuth2Client client = this.clientService.findById(realmId, clientUuid)
				.filter(OAuth2Client::enabled)
				.orElseThrow(() -> createException(
						OrganizationParameterSupport.invalidRequestError("Client is not available"),
						authRequest,
						registeredClient
				));

		if (authRequest.getPrincipal() instanceof Authentication principalAuth
				&& principalAuth.isAuthenticated()
				&& principalAuth.getPrincipal() instanceof WardenUserDetails userDetails
				&& !realmId.equals(userDetails.getRealmId())) {
			throw createException(
					OrganizationParameterSupport.accessDeniedError("Authenticated user does not belong to this realm"),
					authRequest,
					registeredClient
			);
		}

		if (orgIdentifierOpt.isEmpty()) {
			if (client.loginExperience() == ClientLoginExperience.BUSINESS_USERS) {
				throw createException(
						OrganizationParameterSupport.invalidRequestError(
								"Organization parameter is required for this application"),
						authRequest,
						registeredClient
				);
			}
			return;
		}

		if (client.loginExperience() == ClientLoginExperience.INDIVIDUALS) {
			throw createException(
					OrganizationParameterSupport.invalidRequestError(
							"Organization parameter is not allowed for this application"),
					authRequest,
					registeredClient
			);
		}

		String orgIdentifier = orgIdentifierOpt.get();
		Organization org = this.organizationLookup.findByIdentifier(realmId, orgIdentifier)
				.orElseThrow(() -> createException(
						OrganizationParameterSupport.invalidRequestError("Organization is not available"),
						authRequest,
						registeredClient
				));

		if (!this.organizationLookup.isApplicationAllowed(realmId, org.id(), client)) {
			throw createException(
					OrganizationParameterSupport.accessDeniedError(
							"Application is not allowed for this organization"),
					authRequest,
					registeredClient
			);
		}

		if (authRequest.getPrincipal() instanceof Authentication principalAuth
				&& principalAuth.isAuthenticated()
				&& principalAuth.getPrincipal() instanceof WardenUserDetails userDetails) {
			if (!realmId.equals(userDetails.getRealmId())
					|| !this.organizationLookup.isEffectiveMember(realmId, org.id(), userDetails.getUserId())) {
				throw createException(
						OrganizationParameterSupport.accessDeniedError(
								"User is not authorized for this organization"),
						authRequest,
						registeredClient
				);
			}
		}
	}

	private static OAuth2AuthorizationCodeRequestAuthenticationException createException(
			OAuth2Error error,
			OAuth2AuthorizationCodeRequestAuthenticationToken authRequest,
			RegisteredClient registeredClient
	) {
		String redirectUri = StringUtils.hasText(authRequest.getRedirectUri())
				? authRequest.getRedirectUri()
				: (!registeredClient.getRedirectUris().isEmpty()
						? registeredClient.getRedirectUris().iterator().next()
						: null);
		OAuth2AuthorizationCodeRequestAuthenticationToken result =
				new OAuth2AuthorizationCodeRequestAuthenticationToken(
						authRequest.getAuthorizationUri(),
						authRequest.getClientId(),
						(Authentication) authRequest.getPrincipal(),
						redirectUri,
						authRequest.getState(),
						authRequest.getScopes(),
						authRequest.getAdditionalParameters()
				);
		result.setAuthenticated(true);
		return new OAuth2AuthorizationCodeRequestAuthenticationException(error, result);
	}

}
