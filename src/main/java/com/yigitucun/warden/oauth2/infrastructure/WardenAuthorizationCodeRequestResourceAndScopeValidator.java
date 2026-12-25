package com.yigitucun.warden.oauth2.infrastructure;

import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;

import com.yigitucun.warden.resourceserver.application.InvalidResourceTargetException;
import com.yigitucun.warden.resourceserver.application.ResourceServerService;
import com.yigitucun.warden.resourceserver.application.ValidatedResourceTarget;
import com.yigitucun.warden.resourceserver.domain.ApiAccessChannel;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationValidator;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.util.StringUtils;

final class WardenAuthorizationCodeRequestResourceAndScopeValidator
		implements Consumer<OAuth2AuthorizationCodeRequestAuthenticationContext> {

	private final ResourceServerService resourceServerService;

	WardenAuthorizationCodeRequestResourceAndScopeValidator(ResourceServerService resourceServerService) {
		this.resourceServerService = resourceServerService;
	}

	@Override
	public void accept(OAuth2AuthorizationCodeRequestAuthenticationContext context) {
		OAuth2AuthorizationCodeRequestAuthenticationToken authRequest = context.getAuthentication();
		RegisteredClient registeredClient = context.getRegisteredClient();

		List<String> requestedResources;
		try {
			requestedResources = ResourceIndicatorSupport.extractResources(authRequest.getAdditionalParameters());
		}
		catch (InvalidResourceTargetException ex) {
			throw createException(
					ResourceIndicatorSupport.invalidTargetError(ex.getMessage()),
					authRequest,
					registeredClient
			);
		}

		if (requestedResources.isEmpty()) {
			OAuth2AuthorizationCodeRequestAuthenticationValidator.DEFAULT_SCOPE_VALIDATOR.accept(context);
			return;
		}

		ValidatedResourceTarget target;
		try {
			UUID realmId = ResourceIndicatorSupport.requireRealmId();
			UUID clientId = ResourceIndicatorSupport.parseClientUuid(registeredClient);
			target = this.resourceServerService.validateAuthorizationTarget(
					realmId,
					clientId,
					ApiAccessChannel.USER_DELEGATED,
					requestedResources
			);
		}
		catch (InvalidResourceTargetException ex) {
			throw createException(
					ResourceIndicatorSupport.invalidTargetError(ex.getMessage()),
					authRequest,
					registeredClient
			);
		}

		Set<String> requestedScopes = authRequest.getScopes();
		if (!ResourceIndicatorSupport.validateScopes(
				requestedScopes,
				registeredClient.getScopes(),
				target.allowedApiScopes(),
				true
		)) {
			throw createException(
					new OAuth2Error(
							OAuth2ErrorCodes.INVALID_SCOPE,
							"OAuth 2.0 Parameter: scope",
							"https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1"
					),
					authRequest,
					registeredClient
			);
		}
	}

	private static OAuth2AuthorizationCodeRequestAuthenticationException createException(
			OAuth2Error error,
			OAuth2AuthorizationCodeRequestAuthenticationToken authRequest,
			RegisteredClient registeredClient
	) {
		String redirectUri = StringUtils.hasText(authRequest.getRedirectUri())
				? authRequest.getRedirectUri()
				: registeredClient.getRedirectUris().iterator().next();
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
