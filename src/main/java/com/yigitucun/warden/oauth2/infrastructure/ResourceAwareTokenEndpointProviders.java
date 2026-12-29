package com.yigitucun.warden.oauth2.infrastructure;

import java.security.Principal;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.oauth2.application.RefreshTokenReuseService;
import com.yigitucun.warden.oauth2.application.RefreshTokenReuseService.ClaimResult;
import com.yigitucun.warden.oauth2.application.RefreshTokenReuseService.ClaimStatus;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.resourceserver.application.InvalidResourceTargetException;
import com.yigitucun.warden.resourceserver.application.ResourceServerService;
import com.yigitucun.warden.resourceserver.application.ValidatedResourceTarget;
import com.yigitucun.warden.resourceserver.domain.ApiAccessChannel;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpHeaders;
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
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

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
				OrganizationGrantContext.clear();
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
		private final @Nullable OAuth2ClientService clientService;
		private final @Nullable OrganizationLookup organizationLookup;

		AuthorizationCodeResourceProvider(
				OAuth2AuthorizationCodeAuthenticationProvider delegate,
				OAuth2AuthorizationService authorizationService,
				ResourceServerService resourceServerService
		) {
			this(delegate, authorizationService, resourceServerService, null, null);
		}

		AuthorizationCodeResourceProvider(
				OAuth2AuthorizationCodeAuthenticationProvider delegate,
				OAuth2AuthorizationService authorizationService,
				ResourceServerService resourceServerService,
				@Nullable OAuth2ClientService clientService,
				@Nullable OrganizationLookup organizationLookup
		) {
			this.delegate = delegate;
			this.authorizationService = authorizationService;
			this.resourceServerService = resourceServerService;
			this.clientService = clientService;
			this.organizationLookup = organizationLookup;
		}

		@Override
		public Authentication authenticate(Authentication authentication) throws AuthenticationException {
			OAuth2AuthorizationCodeAuthenticationToken token =
					(OAuth2AuthorizationCodeAuthenticationToken) authentication;
			try {
				prepareContexts(token);
				return this.delegate.authenticate(authentication);
			}
			finally {
				ResourceGrantContext.clear();
				OrganizationGrantContext.clear();
			}
		}

		private void prepareContexts(OAuth2AuthorizationCodeAuthenticationToken token) {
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

			prepareOrganizationGrantContext(
					registeredClient,
					authorization,
					authRequest,
					token.getAdditionalParameters(),
					this.clientService,
					this.organizationLookup
			);
			prepareResourceGrantContext(registeredClient, authorization, authRequest, token.getAdditionalParameters());
		}

		private void prepareResourceGrantContext(
				RegisteredClient registeredClient,
				OAuth2Authorization authorization,
				OAuth2AuthorizationRequest authRequest,
				Map<String, Object> tokenAdditionalParameters
		) {
			List<String> grantedResources;
			List<String> requestedResources;
			try {
				grantedResources = ResourceIndicatorSupport.extractResources(authRequest.getAdditionalParameters());
				requestedResources = ResourceIndicatorSupport.extractResources(tokenAdditionalParameters);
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
		private final @Nullable OAuth2ClientService clientService;
		private final @Nullable OrganizationLookup organizationLookup;
		private final @Nullable RefreshTokenReuseService refreshTokenReuseService;

		RefreshTokenResourceProvider(
				OAuth2RefreshTokenAuthenticationProvider delegate,
				OAuth2AuthorizationService authorizationService,
				ResourceServerService resourceServerService
		) {
			this(delegate, authorizationService, resourceServerService, null, null, null);
		}

		RefreshTokenResourceProvider(
				OAuth2RefreshTokenAuthenticationProvider delegate,
				OAuth2AuthorizationService authorizationService,
				ResourceServerService resourceServerService,
				@Nullable OAuth2ClientService clientService,
				@Nullable OrganizationLookup organizationLookup
		) {
			this(delegate, authorizationService, resourceServerService, clientService, organizationLookup, null);
		}

		RefreshTokenResourceProvider(
				OAuth2RefreshTokenAuthenticationProvider delegate,
				OAuth2AuthorizationService authorizationService,
				ResourceServerService resourceServerService,
				@Nullable OAuth2ClientService clientService,
				@Nullable OrganizationLookup organizationLookup,
				@Nullable RefreshTokenReuseService refreshTokenReuseService
		) {
			this.delegate = delegate;
			this.authorizationService = authorizationService;
			this.resourceServerService = resourceServerService;
			this.clientService = clientService;
			this.organizationLookup = organizationLookup;
			this.refreshTokenReuseService = refreshTokenReuseService;
		}

		@Override
		public Authentication authenticate(Authentication authentication) throws AuthenticationException {
			OAuth2RefreshTokenAuthenticationToken token =
					(OAuth2RefreshTokenAuthenticationToken) authentication;
			try {
				prepareContexts(token);
				if (this.refreshTokenReuseService == null) {
					return this.delegate.authenticate(authentication);
				}
				return authenticateWithReuseDetection(token, authentication);
			}
			finally {
				ResourceGrantContext.clear();
				OrganizationGrantContext.clear();
			}
		}

		private Authentication authenticateWithReuseDetection(
				OAuth2RefreshTokenAuthenticationToken token,
				Authentication authentication
		) {
			RegisteredClient registeredClient = extractRegisteredClient(token.getPrincipal());
			if (registeredClient == null
					|| registeredClient.getTokenSettings().isReuseRefreshTokens()) {
				return this.delegate.authenticate(authentication);
			}
			UUID realmId = RealmContext.currentOptional().map(r -> r.id()).orElse(null);
			UUID clientUuid = parseUuidOrNull(registeredClient.getId());
			if (realmId == null || clientUuid == null) {
				return this.delegate.authenticate(authentication);
			}

			String tokenHash = WardenOAuth2AuthorizationService.sha256Hex(token.getRefreshToken());
			HttpServletRequest request = currentHttpRequest();
			String sourceIp = request != null ? request.getRemoteAddr() : null;
			String userAgent = request != null ? request.getHeader(HttpHeaders.USER_AGENT) : null;

			ClaimResult claim = this.refreshTokenReuseService.claimForRotation(
					realmId,
					clientUuid,
					registeredClient.getClientId(),
					tokenHash,
					sourceIp,
					userAgent
			);
			if (claim.status() != ClaimStatus.CLAIMED) {
				throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT);
			}

			Authentication authenticated;
			try {
				authenticated = this.delegate.authenticate(authentication);
			}
			catch (RuntimeException ex) {
				this.refreshTokenReuseService.releaseUnrotatedClaim(realmId, tokenHash);
				throw ex;
			}

			if (claim.authorizationId() != null
					&& this.refreshTokenReuseService.isFamilyRevoked(realmId, claim.authorizationId())) {
				throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT);
			}
			return authenticated;
		}

		private static @Nullable HttpServletRequest currentHttpRequest() {
			if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attrs) {
				return attrs.getRequest();
			}
			return null;
		}

		private static @Nullable UUID parseUuidOrNull(String value) {
			try {
				return UUID.fromString(value);
			}
			catch (IllegalArgumentException ex) {
				return null;
			}
		}

		private void prepareContexts(OAuth2RefreshTokenAuthenticationToken token) {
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
			prepareOrganizationGrantContext(
					registeredClient,
					authorization,
					authRequest,
					token.getAdditionalParameters(),
					this.clientService,
					this.organizationLookup
			);
			prepareResourceGrantContext(registeredClient, authorization, authRequest, token);
		}

		private void prepareResourceGrantContext(
				RegisteredClient registeredClient,
				OAuth2Authorization authorization,
				@Nullable OAuth2AuthorizationRequest authRequest,
				OAuth2RefreshTokenAuthenticationToken token
		) {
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

	private static void prepareOrganizationGrantContext(
			RegisteredClient registeredClient,
			OAuth2Authorization authorization,
			@Nullable OAuth2AuthorizationRequest authRequest,
			Map<String, Object> tokenAdditionalParameters,
			@Nullable OAuth2ClientService clientService,
			@Nullable OrganizationLookup organizationLookup
	) {
		Optional<String> authorizedOrgOpt;
		Optional<String> requestedOrgOpt;
		try {
			authorizedOrgOpt = authRequest != null
					? OrganizationParameterSupport.extractOrganization(authRequest.getAdditionalParameters())
					: Optional.empty();
			requestedOrgOpt = OrganizationParameterSupport.extractOrganization(tokenAdditionalParameters);
		}
		catch (OrganizationParameterSupport.InvalidOrganizationParameterException ex) {
			throw new OAuth2AuthenticationException(OrganizationParameterSupport.invalidRequestError(ex.getMessage()));
		}

		if (authorizedOrgOpt.isEmpty() && requestedOrgOpt.isPresent()) {
			throw new OAuth2AuthenticationException(OrganizationParameterSupport.invalidRequestError(
					"Cannot request organization parameter without an original organization grant"));
		}

		if (clientService == null || organizationLookup == null) {
			if (authorizedOrgOpt.isPresent()) {
				throw new OAuth2AuthenticationException(OrganizationParameterSupport.invalidRequestError(
						"Organization context cannot be validated"));
			}
			return;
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

		OAuth2Client client = clientService.findById(realmId, clientUuid)
				.filter(OAuth2Client::enabled)
				.orElseThrow(() -> new OAuth2AuthenticationException(
						OrganizationParameterSupport.invalidRequestError("Client is not available")));

		if (authorizedOrgOpt.isEmpty()) {
			if (client.loginExperience() == ClientLoginExperience.BUSINESS_USERS) {
				throw new OAuth2AuthenticationException(OrganizationParameterSupport.accessDeniedError(
						"Organization context is required for this application"));
			}
			return;
		}

		if (client.loginExperience() == ClientLoginExperience.INDIVIDUALS) {
			throw new OAuth2AuthenticationException(OrganizationParameterSupport.accessDeniedError(
					"Organization context is not allowed for this application"));
		}

		String authorizedOrgIdentifier = authorizedOrgOpt.get();
		Organization org = organizationLookup.findByIdentifier(realmId, authorizedOrgIdentifier)
				.orElseThrow(() -> new OAuth2AuthenticationException(
						OrganizationParameterSupport.accessDeniedError("Organization is not available")));

		if (requestedOrgOpt.isPresent()) {
			String requested = requestedOrgOpt.get();
			if (!requested.equals(org.publicId()) && !requested.equals(org.name())) {
				throw new OAuth2AuthenticationException(OrganizationParameterSupport.invalidRequestError(
						"Requested organization does not match the authorized organization"));
			}
		}

		if (!organizationLookup.isApplicationAllowed(realmId, org.id(), client)) {
			throw new OAuth2AuthenticationException(OrganizationParameterSupport.accessDeniedError(
					"Application is not allowed for this organization"));
		}

		WardenUserDetails userDetails = extractUserDetails(authorization);
		if (userDetails == null
				|| !realmId.equals(userDetails.getRealmId())
				|| !organizationLookup.isEffectiveMember(realmId, org.id(), userDetails.getUserId())) {
			throw new OAuth2AuthenticationException(OrganizationParameterSupport.accessDeniedError(
					"User is not authorized for this organization"));
		}

		List<String> orgRoles = organizationLookup.findEffectiveOrgRoleNames(
				realmId,
				org.id(),
				userDetails.getUserId()
		);
		OrganizationGrantContext.set(new OrganizationGrantContext.ResolvedOrganizationGrant(
				org.id(),
				org.publicId(),
				org.name(),
				orgRoles
		));
	}

	private static @Nullable WardenUserDetails extractUserDetails(OAuth2Authorization authorization) {
		Object principalAttr = authorization.getAttribute(Principal.class.getName());
		if (principalAttr instanceof Authentication authentication
				&& authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
			return userDetails;
		}
		return null;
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
