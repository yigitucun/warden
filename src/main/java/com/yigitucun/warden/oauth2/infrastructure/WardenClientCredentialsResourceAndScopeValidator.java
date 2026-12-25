package com.yigitucun.warden.oauth2.infrastructure;

import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;

import com.yigitucun.warden.resourceserver.application.InvalidResourceTargetException;
import com.yigitucun.warden.resourceserver.application.ResourceServerService;
import com.yigitucun.warden.resourceserver.application.ValidatedResourceTarget;
import com.yigitucun.warden.resourceserver.domain.ApiAccessChannel;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationValidator;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

final class WardenClientCredentialsResourceAndScopeValidator
		implements Consumer<OAuth2ClientCredentialsAuthenticationContext> {

	private final ResourceServerService resourceServerService;

	WardenClientCredentialsResourceAndScopeValidator(ResourceServerService resourceServerService) {
		this.resourceServerService = resourceServerService;
	}

	@Override
	public void accept(OAuth2ClientCredentialsAuthenticationContext context) {
		OAuth2ClientCredentialsAuthenticationToken token = context.getAuthentication();
		RegisteredClient registeredClient = context.getRegisteredClient();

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

}
