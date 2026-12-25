package com.yigitucun.warden.oauth2.infrastructure;

import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.resourceserver.application.InvalidResourceTargetException;
import com.yigitucun.warden.resourceserver.application.ResourceServerService;
import com.yigitucun.warden.resourceserver.application.ValidatedResourceTarget;
import com.yigitucun.warden.resourceserver.domain.ApiAccessChannel;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

final class ResourceAwareTokenEndpointProviders {

	private static final OAuth2TokenType AUTHORIZATION_CODE_TOKEN_TYPE =
			new OAuth2TokenType(OAuth2ParameterNames.CODE);

	private ResourceAwareTokenEndpointProviders() {
	}

	static final class ClientCredentialsCleanupWrapper implements AuthenticationProvider {

		private final OAuth2ClientCredentialsAuthenticationProvider delegate;

		ClientCredentialsCleanupWrapper(OAuth2ClientCredentialsAuthenticationProvider delegate) {
			this.delegate = delegate;
		}

		@Override
		public Authentication authenticate(Authentication authentication) throws AuthenticationException {
			try {
				return this.delegate.authenticate(authentication);
			}
			finally {
				ResourceGrantContext.clear();
			}
		}

		@Override
		public boolean supports(Class<?> authentication) {
			return this.delegate.supports(authentication);
		}

	}

	static final class AuthorizationCodeResourceProvider implements AuthenticationProvider {

		private final OAuth2AuthorizationCodeAuthenticationProvider delegate;
		private final OAuth2AuthorizationService authorizationService;
		private final ResourceServerService resourceServerService;

		AuthorizationCodeResourceProvider(
				OAuth2AuthorizationCodeAuthenticationProvider delegate,
				OAuth2AuthorizationService authorizationService,
				ResourceServerService resourceServerService
		) {
			this.delegate = delegate;
			this.authorizationService = authorizationService;
			this.resourceServerService = resourceServerService;
		}

		@Override
		public Authentication authenticate(Authentication authentication) throws AuthenticationException {
			OAuth2AuthorizationCodeAuthenticationToken token =
					(OAuth2AuthorizationCodeAuthenticationToken) authentication;
			try {
				prepareGrantContext(token);
				return this.delegate.authenticate(authentication);
			}
			finally {
				ResourceGrantContext.clear();
			}
		}

		private void prepareGrantContext(OAuth2AuthorizationCodeAuthenticationToken token) {
			RegisteredClient registeredClient = extractRegisteredClient(token.getPrincipal());
			if (registeredClient == null) {
				return;
			}
			OAuth2Authorization authorization = this.authorizationService.findByToken(
					token.getCode(),
					AUTHORIZATION_CODE_TOKEN_TYPE
			);
			if (authorization == null) {
				return;
			}
			OAuth2AuthorizationRequest authRequest =
					authorization.getAttribute(OAuth2AuthorizationRequest.class.getName());
			if (authRequest == null || !registeredClient.getClientId().equals(authRequest.getClientId())) {
				return;
			}

			List<String> grantedResources;
			List<String> requestedResources;
			try {
				grantedResources = ResourceIndicatorSupport.extractResources(authRequest.getAdditionalParameters());
				requestedResources = ResourceIndicatorSupport.extractResources(token.getAdditionalParameters());
			}
			catch (InvalidResourceTargetException ex) {
				throw new OAuth2AuthenticationException(ResourceIndicatorSupport.invalidTargetError(ex.getMessage()));
			}

			List<String> effectiveResources;
			if (!requestedResources.isEmpty()) {
				if (!grantedResources.containsAll(requestedResources)) {
					throw new OAuth2AuthenticationException(ResourceIndicatorSupport.invalidTargetError(
							"Requested resource was not authorized in the authorization request"));
				}
				effectiveResources = requestedResources;
			}
			else {
				effectiveResources = grantedResources;
			}

			if (effectiveResources.isEmpty()) {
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
						effectiveResources
				);
			}
			catch (InvalidResourceTargetException ex) {
				throw new OAuth2AuthenticationException(ResourceIndicatorSupport.invalidTargetError(ex.getMessage()));
			}

			if (!ResourceIndicatorSupport.validateScopes(
					authorization.getAuthorizedScopes(),
					registeredClient.getScopes(),
					target.allowedApiScopes(),
					true
			)) {
				throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_SCOPE);
			}

			ResourceGrantContext.set(new ResourceGrantContext.ResolvedResourceGrant(
					target.audiences(),
					target.minAccessTokenTtlSeconds()
			));
		}

		@Override
		public boolean supports(Class<?> authentication) {
			return this.delegate.supports(authentication);
		}

	}

	static final class RefreshTokenResourceProvider implements AuthenticationProvider {

		private final OAuth2RefreshTokenAuthenticationProvider delegate;
		private final OAuth2AuthorizationService authorizationService;
		private final ResourceServerService resourceServerService;

		RefreshTokenResourceProvider(
				OAuth2RefreshTokenAuthenticationProvider delegate,
				OAuth2AuthorizationService authorizationService,
				ResourceServerService resourceServerService
		) {
			this.delegate = delegate;
			this.authorizationService = authorizationService;
			this.resourceServerService = resourceServerService;
		}

		@Override
		public Authentication authenticate(Authentication authentication) throws AuthenticationException {
			OAuth2RefreshTokenAuthenticationToken token =
					(OAuth2RefreshTokenAuthenticationToken) authentication;
			try {
				prepareGrantContext(token);
				return this.delegate.authenticate(authentication);
			}
			finally {
				ResourceGrantContext.clear();
			}
		}

		private void prepareGrantContext(OAuth2RefreshTokenAuthenticationToken token) {
			RegisteredClient registeredClient = extractRegisteredClient(token.getPrincipal());
			if (registeredClient == null) {
				return;
			}
			OAuth2Authorization authorization = this.authorizationService.findByToken(
					token.getRefreshToken(),
					OAuth2TokenType.REFRESH_TOKEN
			);
			if (authorization == null || !registeredClient.getId().equals(authorization.getRegisteredClientId())) {
				return;
			}

			OAuth2AuthorizationRequest authRequest =
					authorization.getAttribute(OAuth2AuthorizationRequest.class.getName());
			List<String> originalResources;
			List<String> requestedResources;
			try {
				originalResources = authRequest != null
						? ResourceIndicatorSupport.extractResources(authRequest.getAdditionalParameters())
						: List.of();
				requestedResources = ResourceIndicatorSupport.extractResources(token.getAdditionalParameters());
			}
			catch (InvalidResourceTargetException ex) {
				throw new OAuth2AuthenticationException(ResourceIndicatorSupport.invalidTargetError(ex.getMessage()));
			}

			if (originalResources.isEmpty() && !requestedResources.isEmpty()) {
				throw new OAuth2AuthenticationException(ResourceIndicatorSupport.invalidTargetError(
						"Cannot request resource parameter on a refresh token without an original resource grant"));
			}
			if (originalResources.isEmpty()) {
				return;
			}
			if (!requestedResources.isEmpty() && !originalResources.containsAll(requestedResources)) {
				throw new OAuth2AuthenticationException(ResourceIndicatorSupport.invalidTargetError(
						"Requested resource exceeds the resources authorized on the refresh token"));
			}

			List<String> effectiveResources = requestedResources.isEmpty() ? originalResources : requestedResources;

			ValidatedResourceTarget target;
			try {
				UUID realmId = ResourceIndicatorSupport.requireRealmId();
				UUID clientId = ResourceIndicatorSupport.parseClientUuid(registeredClient);
				target = this.resourceServerService.validateAuthorizationTarget(
						realmId,
						clientId,
						ApiAccessChannel.USER_DELEGATED,
						effectiveResources
				);
			}
			catch (InvalidResourceTargetException ex) {
				throw new OAuth2AuthenticationException(ResourceIndicatorSupport.invalidTargetError(ex.getMessage()));
			}

			Set<String> effectiveScopes = token.getScopes().isEmpty()
					? authorization.getAuthorizedScopes()
					: token.getScopes();
			if (!ResourceIndicatorSupport.validateScopes(
					effectiveScopes,
					registeredClient.getScopes(),
					target.allowedApiScopes(),
					true
			)) {
				throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_SCOPE);
			}

			ResourceGrantContext.set(new ResourceGrantContext.ResolvedResourceGrant(
					target.audiences(),
					target.minAccessTokenTtlSeconds()
			));
		}

		@Override
		public boolean supports(Class<?> authentication) {
			return this.delegate.supports(authentication);
		}

	}

	private static RegisteredClient extractRegisteredClient(Object principal) {
		if (principal instanceof OAuth2ClientAuthenticationToken clientAuth
				&& clientAuth.isAuthenticated()
				&& clientAuth.getRegisteredClient() != null) {
			return clientAuth.getRegisteredClient();
		}
		return null;
	}

}
