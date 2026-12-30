package com.yigitucun.warden.oauth2.infrastructure;

import java.security.Principal;
import java.time.Instant;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import org.jspecify.annotations.Nullable;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2DeviceCode;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationRequestAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceCodeAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceCodeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;

/**
 * Wraps Spring Authorization Server's {@link OAuth2DeviceCodeAuthenticationProvider} to enforce:
 * <ul>
 *   <li>RFC 8628 §3.5 {@code expired_token}, {@code access_denied}, and {@code slow_down} (DB-backed backoff)</li>
 *   <li>Strict one-time {@code device_code} redemption</li>
 *   <li>OIDC {@code id_token} issuance when the {@code openid} scope is authorized (using {@link JwtEncoder} and
 *       the shared {@link OAuth2TokenCustomizer} so {@code RS256/ES256/EdDSA}, {@code sub_format}, and claim templates
 *       all apply consistently)</li>
 * </ul>
 */
final class DeviceCodeTokenProvider implements AuthenticationProvider {

	private static final String DEVICE_ERROR_URI = "https://datatracker.ietf.org/doc/html/rfc8628#section-3.5";
	private static final OAuth2TokenType DEVICE_CODE_TOKEN_TYPE = new OAuth2TokenType(OAuth2ParameterNames.DEVICE_CODE);
	private static final OAuth2TokenType ID_TOKEN_TOKEN_TYPE = new OAuth2TokenType(OidcParameterNames.ID_TOKEN);

	private final OAuth2DeviceCodeAuthenticationProvider delegate;
	private final OAuth2AuthorizationService authorizationService;
	private final WardenOAuth2AuthorizationService wardenAuthorizationService;
	private final OAuth2TokenGenerator<Jwt> idTokenGenerator;

	DeviceCodeTokenProvider(
			OAuth2DeviceCodeAuthenticationProvider delegate,
			OAuth2AuthorizationService authorizationService,
			WardenOAuth2AuthorizationService wardenAuthorizationService,
			JwtEncoder jwtEncoder,
			OAuth2TokenCustomizer<JwtEncodingContext> jwtTokenCustomizer
	) {
		this.delegate = delegate;
		this.authorizationService = authorizationService;
		this.wardenAuthorizationService = wardenAuthorizationService;
		JwtGenerator jwtGenerator = new JwtGenerator(jwtEncoder);
		jwtGenerator.setJwtCustomizer(jwtTokenCustomizer);
		this.idTokenGenerator = jwtGenerator;
	}

	@Override
	public Authentication authenticate(Authentication authentication) throws AuthenticationException {
		OAuth2DeviceCodeAuthenticationToken token = (OAuth2DeviceCodeAuthenticationToken) authentication;
		RegisteredClient registeredClient = extractRegisteredClient(token.getPrincipal());
		if (registeredClient == null) {
			return this.delegate.authenticate(authentication);
		}

		Realm realm = RealmContext.currentOptional().orElse(null);
		if (realm == null) {
			return this.delegate.authenticate(authentication);
		}

		String rawDeviceCode = token.getDeviceCode();
		OAuth2Authorization authorization = this.authorizationService.findByToken(rawDeviceCode, DEVICE_CODE_TOKEN_TYPE);
		if (authorization == null || !registeredClient.getId().equals(authorization.getRegisteredClientId())) {
			return this.delegate.authenticate(authentication);
		}

		OAuth2Authorization.Token<OAuth2DeviceCode> deviceCodeToken = authorization.getToken(OAuth2DeviceCode.class);
		if (deviceCodeToken == null) {
			throw oauth2Error(OAuth2ErrorCodes.INVALID_GRANT, "Invalid device_code");
		}

		// Explicit denial takes precedence over pending/polling checks.
		if (this.wardenAuthorizationService.isDeviceDenied(realm.id(), authorization.getId())) {
			throw oauth2Error(OAuth2ErrorCodes.ACCESS_DENIED, "The authorization request was denied by the user");
		}

		// One-time redemption check: device_code invalidated after access token was already issued.
		if (deviceCodeToken.isInvalidated()) {
			throw oauth2Error(OAuth2ErrorCodes.INVALID_GRANT, "The device_code has already been redeemed");
		}

		// Expiration check (RFC 8628 §3.5 expired_token).
		Instant now = Instant.now();
		if (deviceCodeToken.isExpired()
				|| (deviceCodeToken.getToken().getExpiresAt() != null
						&& !now.isBefore(deviceCodeToken.getToken().getExpiresAt()))) {
			throw oauth2Error("expired_token", "The device_code has expired");
		}

		// DB-backed, multi-node-safe polling interval enforcement (RFC 8628 §3.5 slow_down).
		int defaultInterval = realm.devicePollingIntervalSeconds();
		WardenOAuth2AuthorizationService.DevicePollCheckResult pollCheck =
				this.wardenAuthorizationService.recordDevicePollingAttempt(
						realm.id(),
						rawDeviceCode,
						now,
						defaultInterval
				);
		if (pollCheck == WardenOAuth2AuthorizationService.DevicePollCheckResult.DENIED) {
			throw oauth2Error(OAuth2ErrorCodes.ACCESS_DENIED, "The authorization request was denied by the user");
		}
		if (pollCheck == WardenOAuth2AuthorizationService.DevicePollCheckResult.SLOW_DOWN) {
			throw oauth2Error("slow_down", "Polling too frequently; please increase the polling interval");
		}

		Authentication authenticated = this.delegate.authenticate(authentication);
		if (!(authenticated instanceof OAuth2AccessTokenAuthenticationToken accessTokenAuth)) {
			return authenticated;
		}

		return attachIdTokenIfOpenId(realm.id(), authorization.getId(), registeredClient, accessTokenAuth);
	}

	private OAuth2AccessTokenAuthenticationToken attachIdTokenIfOpenId(
			UUID realmId,
			String authorizationId,
			RegisteredClient registeredClient,
			OAuth2AccessTokenAuthenticationToken accessTokenAuth
	) {
		Set<String> grantedScopes = accessTokenAuth.getAccessToken().getScopes();
		if (grantedScopes == null || !grantedScopes.contains(OidcScopes.OPENID)) {
			return accessTokenAuth;
		}
		if (accessTokenAuth.getAdditionalParameters().containsKey(OidcParameterNames.ID_TOKEN)) {
			return accessTokenAuth;
		}

		OAuth2Authorization updatedAuthorization = this.authorizationService.findById(authorizationId);
		if (updatedAuthorization == null) {
			return accessTokenAuth;
		}
		Object principalAttr = updatedAuthorization.getAttribute(Principal.class.getName());
		if (!(principalAttr instanceof Authentication authorizedPrincipal)) {
			return accessTokenAuth;
		}

		DefaultOAuth2TokenContext tokenContext = DefaultOAuth2TokenContext.builder()
				.registeredClient(registeredClient)
				.principal(authorizedPrincipal)
				.authorizationServerContext(AuthorizationServerContextHolder.getContext())
				.authorization(updatedAuthorization)
				.authorizedScopes(updatedAuthorization.getAuthorizedScopes())
				.tokenType(ID_TOKEN_TOKEN_TYPE)
				.authorizationGrantType(AuthorizationGrantType.DEVICE_CODE)
				.authorizationGrant(accessTokenAuth)
				.build();

		OAuth2Token generated = this.idTokenGenerator.generate(tokenContext);
		if (!(generated instanceof Jwt idTokenJwt)) {
			return accessTokenAuth;
		}

		OidcIdToken idToken = new OidcIdToken(
				idTokenJwt.getTokenValue(),
				idTokenJwt.getIssuedAt(),
				idTokenJwt.getExpiresAt(),
				idTokenJwt.getClaims()
		);
		OAuth2Authorization withIdToken = OAuth2Authorization.from(updatedAuthorization)
				.token(idToken, metadata -> metadata.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME, idToken.getClaims()))
				.build();
		this.authorizationService.save(withIdToken);

		Map<String, Object> additionalParameters = new LinkedHashMap<>(accessTokenAuth.getAdditionalParameters());
		additionalParameters.put(OidcParameterNames.ID_TOKEN, idToken.getTokenValue());
		return new OAuth2AccessTokenAuthenticationToken(
				accessTokenAuth.getRegisteredClient(),
				(Authentication) accessTokenAuth.getPrincipal(),
				accessTokenAuth.getAccessToken(),
				accessTokenAuth.getRefreshToken(),
				additionalParameters
		);
	}

	@Override
	public boolean supports(Class<?> authentication) {
		return this.delegate.supports(authentication);
	}

	private static @Nullable RegisteredClient extractRegisteredClient(Object principal) {
		if (principal instanceof OAuth2ClientAuthenticationToken clientAuth
				&& clientAuth.isAuthenticated()
				&& clientAuth.getRegisteredClient() != null) {
			return clientAuth.getRegisteredClient();
		}
		return null;
	}

	private static OAuth2AuthenticationException oauth2Error(String errorCode, String description) {
		return new OAuth2AuthenticationException(new OAuth2Error(errorCode, description, DEVICE_ERROR_URI));
	}

	/**
	 * Wraps Spring Authorization Server's {@link OAuth2DeviceAuthorizationRequestAuthenticationProvider}
	 * to allow the {@code openid} scope on RFC 8628 device authorization requests when configured on the
	 * registered client. SAS 7.0.10 rejects {@code openid} directly on the device authorization endpoint;
	 * this wrapper validates it against the client's allowed scopes, delegates without {@code openid},
	 * and restores {@code openid} onto the persisted authorization so user verification and token
	 * issuance produce an OIDC {@code id_token}.
	 */
	static final class DeviceAuthorizationRequestProvider implements AuthenticationProvider {

		private static final String REQUEST_ERROR_URI = "https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1";
		private final OAuth2DeviceAuthorizationRequestAuthenticationProvider delegate;
		private final OAuth2AuthorizationService authorizationService;

		DeviceAuthorizationRequestProvider(
				OAuth2DeviceAuthorizationRequestAuthenticationProvider delegate,
				OAuth2AuthorizationService authorizationService
		) {
			this.delegate = delegate;
			this.authorizationService = authorizationService;
		}

		@Override
		public Authentication authenticate(Authentication authentication) throws AuthenticationException {
			OAuth2DeviceAuthorizationRequestAuthenticationToken requestToken =
					(OAuth2DeviceAuthorizationRequestAuthenticationToken) authentication;
			Set<String> requestedScopes = requestToken.getScopes();
			if (requestedScopes == null || !requestedScopes.contains(OidcScopes.OPENID)) {
				return this.delegate.authenticate(authentication);
			}

			RegisteredClient registeredClient = extractRegisteredClient(requestToken.getPrincipal());
			if (registeredClient == null) {
				return this.delegate.authenticate(authentication);
			}
			if (!registeredClient.getAuthorizationGrantTypes().contains(AuthorizationGrantType.DEVICE_CODE)) {
				throw new OAuth2AuthenticationException(new OAuth2Error(
						OAuth2ErrorCodes.UNAUTHORIZED_CLIENT,
						"Client is not authorized to use grant type device_code",
						REQUEST_ERROR_URI
				));
			}
			for (String scope : requestedScopes) {
				if (!registeredClient.getScopes().contains(scope)) {
					throw new OAuth2AuthenticationException(new OAuth2Error(
							OAuth2ErrorCodes.INVALID_SCOPE,
							"OAuth 2.0 Parameter: scope",
							REQUEST_ERROR_URI
					));
				}
			}

			Set<String> delegateScopes = new HashSet<>(requestedScopes);
			delegateScopes.remove(OidcScopes.OPENID);
			OAuth2DeviceAuthorizationRequestAuthenticationToken delegateToken =
					new OAuth2DeviceAuthorizationRequestAuthenticationToken(
							(Authentication) requestToken.getPrincipal(),
							requestToken.getAuthorizationUri(),
							delegateScopes,
							requestToken.getAdditionalParameters()
					);
			Authentication authenticated = this.delegate.authenticate(delegateToken);
			if (!(authenticated instanceof OAuth2DeviceAuthorizationRequestAuthenticationToken deviceAuthResult)) {
				return authenticated;
			}

			OAuth2Authorization saved = this.authorizationService.findByToken(
					deviceAuthResult.getDeviceCode().getTokenValue(),
					DEVICE_CODE_TOKEN_TYPE
			);
			if (saved != null) {
				Set<String> restoredScopes = new HashSet<>(requestedScopes);
				OAuth2Authorization withOpenId = OAuth2Authorization.from(saved)
						.attribute(OAuth2ParameterNames.SCOPE, restoredScopes)
						.build();
				this.authorizationService.save(withOpenId);
			}

			return new OAuth2DeviceAuthorizationRequestAuthenticationToken(
					(Authentication) deviceAuthResult.getPrincipal(),
					requestedScopes,
					deviceAuthResult.getDeviceCode(),
					deviceAuthResult.getUserCode()
			);
		}

		@Override
		public boolean supports(Class<?> authentication) {
			return this.delegate.supports(authentication);
		}

	}

}
