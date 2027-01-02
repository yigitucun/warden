package com.yigitucun.warden.oauth2.infrastructure;

import java.io.IOException;
import java.net.URI;
import java.security.Principal;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.yigitucun.warden.attackprotection.filter.IpBlockEnforcementFilter;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientCredentialService;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.ClaimTemplateCodec;
import com.yigitucun.warden.client.domain.ClaimTemplateRule;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.domain.WardenSystemScopes;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.jwk.domain.JwkKey;
import com.yigitucun.warden.jwk.application.WardenJwtDecoder;
import com.yigitucun.warden.jwk.application.WardenJwtEncoder;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.oauth2.application.RefreshTokenReuseService;
import com.yigitucun.warden.oauth2.web.NonVerifiableCallbackConfirmationFilter;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.permission.application.PermissionService;
import com.yigitucun.warden.oauth2.domain.OAuth2TokenClaims;
import com.yigitucun.warden.ratelimit.filter.RateLimitingFilter;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.resourceserver.application.ResourceServerService;
import com.yigitucun.warden.security.application.AdminAccessService;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.security.filter.MfaEnforcementFilter;
import com.yigitucun.warden.security.filter.UserSessionRevocationFilter;
import com.yigitucun.warden.web.HtmxRedirectSupport;
import com.yigitucun.warden.web.ProtectedEndpointMatcher;
import com.yigitucun.warden.web.SecurityHeaderConstants;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.server.ServletServerHttpResponse;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2DeviceCode;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2UserCode;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2DeviceAuthorizationResponse;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.http.converter.OAuth2DeviceAuthorizationResponseHttpMessageConverter;
import org.springframework.security.oauth2.core.oidc.IdTokenClaimNames;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.StandardClaimNames;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.ClientSecretAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.JwtClientAssertionAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationValidator;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationRequestAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceCodeAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.X509ClientCertificateAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.oidc.web.authentication.OidcLogoutAuthenticationSuccessHandler;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.RedirectUrlBuilder;
import org.springframework.security.web.util.matcher.AndRequestMatcher;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.util.StringUtils;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.CorsUtils;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.context.annotation.ImportRuntimeHints;

@ImportRuntimeHints(OAuth2RuntimeHints.class)
@Configuration(proxyBeanMethods = false)
public class AuthorizationServerConfiguration {

	private static final Logger log = LoggerFactory.getLogger(AuthorizationServerConfiguration.class);
	private static final HttpMessageConverter<OAuth2DeviceAuthorizationResponse> DEVICE_AUTHORIZATION_RESPONSE_CONVERTER =
			new OAuth2DeviceAuthorizationResponseHttpMessageConverter();

	public static final String GROUPS_SCOPE = "groups";
	public static final String GROUPS_CLAIM = "groups";
	public static final String ROLES_CLAIM = "roles";
	public static final String PERMISSIONS_CLAIM = "permissions";
	public static final String ORG_ID_CLAIM = "org_id";
	public static final String ORG_NAME_CLAIM = "org_name";
	public static final String ORG_ROLES_CLAIM = "org_roles";
	private static final String REQUEST_TOKEN_CLAIMS_ATTRIBUTE =
			AuthorizationServerConfiguration.class.getName() + ".TOKEN_CLAIMS";

	private static final Set<String> PROFILE_CLAIMS = Set.of(
			StandardClaimNames.NAME,
			StandardClaimNames.FAMILY_NAME,
			StandardClaimNames.GIVEN_NAME,
			StandardClaimNames.MIDDLE_NAME,
			StandardClaimNames.NICKNAME,
			StandardClaimNames.PREFERRED_USERNAME,
			StandardClaimNames.PROFILE,
			StandardClaimNames.PICTURE,
			StandardClaimNames.WEBSITE,
			StandardClaimNames.GENDER,
			StandardClaimNames.BIRTHDATE,
			StandardClaimNames.ZONEINFO,
			StandardClaimNames.LOCALE,
			StandardClaimNames.UPDATED_AT
	);
	private static final Set<String> EMAIL_CLAIMS = Set.of(
			StandardClaimNames.EMAIL,
			StandardClaimNames.EMAIL_VERIFIED
	);
	private static final Set<String> ADDRESS_CLAIMS = Set.of(StandardClaimNames.ADDRESS);
	private static final Set<String> PHONE_CLAIMS = Set.of(
			StandardClaimNames.PHONE_NUMBER,
			StandardClaimNames.PHONE_NUMBER_VERIFIED
	);

	@Bean
	@Order(Ordered.HIGHEST_PRECEDENCE)
	SecurityFilterChain authorizationServerSecurityFilterChain(
			HttpSecurity http,
			RateLimitingFilter rateLimitingFilter,
			IpBlockEnforcementFilter ipBlockEnforcementFilter,
			RealmService realmService,
			UserSessionService userSessionService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			PasskeyService passkeyService,
			AdminAccessService adminAccessService,
			GroupService groupService,
			OAuth2ClientService clientService,
			OAuth2ClientCredentialService credentialService,
			ResourceServerService resourceServerService,
			UserService userService,
			PermissionService permissionService,
			RegisteredClientRepository registeredClientRepository,
			OAuth2AuthorizationService authorizationService,
			WardenOAuth2AuthorizationService wardenAuthorizationService,
			OAuth2AuthorizationConsentService authorizationConsentService,
			RefreshTokenReuseService refreshTokenReuseService,
			PasswordEncoder passwordEncoder,
			JwtEncoder jwtEncoder,
			OAuth2TokenCustomizer<JwtEncodingContext> jwtTokenCustomizer,
			WardenJwtAssertionReplayCache jwtAssertionReplayCache,
			AuditLogService auditLogService,
			OrganizationLookup organizationLookup,
			OrganizationAuthContextService organizationAuthContextService,
			RequestCache requestCache
	) throws Exception {
		PathPatternRequestMatcher.Builder paths = PathPatternRequestMatcher.withDefaults();
		RequestMatcher oauth2RealmEndpoints = new OrRequestMatcher(
				paths.matcher("/realms/{realm}/oauth2/**"),
				paths.matcher("/realms/{realm}/.well-known/**"),
				paths.matcher("/.well-known/oauth-authorization-server/realms/{realm}"),
				paths.matcher("/realms/{realm}/userinfo"),
				paths.matcher("/realms/{realm}/connect/**")
		);
		// Device verification (/realms/{realm}/oauth2/device_verification) is intentionally handled by
		// SecurityConfiguration + OAuth2DeviceVerificationController so GET NEVER auto-approves (RFC 8628 §5.4).
		RequestMatcher deviceVerificationEndpoint = paths.matcher("/realms/{realm}/oauth2/device_verification");
		RequestMatcher interactiveOAuth2Endpoints = new OrRequestMatcher(
				paths.matcher("/realms/{realm}/oauth2/authorize"),
				paths.matcher("/realms/{realm}/oauth2/consent"),
				paths.matcher("/realms/{realm}/oauth2/callback-confirmation")
		);
		RequestMatcher corsPreflightEndpoints = new OrRequestMatcher(
				paths.matcher(HttpMethod.OPTIONS, "/realms/{realm}/oauth2/token"),
				paths.matcher(HttpMethod.OPTIONS, "/realms/{realm}/oauth2/revoke"),
				paths.matcher(HttpMethod.OPTIONS, "/realms/{realm}/oauth2/introspect"),
				paths.matcher(HttpMethod.OPTIONS, "/realms/{realm}/oauth2/jwks"),
				paths.matcher(HttpMethod.OPTIONS, "/realms/{realm}/oauth2/device_authorization"),
				paths.matcher(HttpMethod.OPTIONS, "/realms/{realm}/.well-known/openid-configuration"),
				paths.matcher(HttpMethod.OPTIONS, "/.well-known/oauth-authorization-server/realms/{realm}"),
				paths.matcher(HttpMethod.OPTIONS, "/realms/{realm}/userinfo")
		);
		RequestMatcher corsPreflightMatcher = new AndRequestMatcher(
				CorsUtils::isPreFlightRequest,
				corsPreflightEndpoints
		);

		WardenJwtClientAssertionDecoderFactory jwtAssertionDecoderFactory =
				new WardenJwtClientAssertionDecoderFactory(credentialService, jwtAssertionReplayCache);
		ClientSecretMultiHashPasswordEncoder multiHashPasswordEncoder =
				new ClientSecretMultiHashPasswordEncoder(passwordEncoder);
		WardenX509ClientCertificateAuthenticationProvider x509Provider =
				new WardenX509ClientCertificateAuthenticationProvider(
						registeredClientRepository,
						authorizationService,
						credentialService,
						Clock.systemUTC()
				);

		OidcLogoutAuthenticationSuccessHandler oidcLogoutSuccessHandler = new OidcLogoutAuthenticationSuccessHandler();
		SecurityContextLogoutHandler securityContextLogoutHandler = new SecurityContextLogoutHandler();
		LogoutHandler oidcLogoutHandler = (request, response, authentication) -> {
			if (authentication instanceof OidcLogoutAuthenticationToken oidcLogout
					&& oidcLogout.isPrincipalAuthenticated()) {
				String sessionId = oidcLogout.getSessionId();
				HttpSession session = request.getSession(false);
				if (StringUtils.hasText(sessionId)) {
					userSessionService.revokeBySessionId(sessionId);
				}
				if (session != null && !session.getId().equals(sessionId)) {
					userSessionService.revokeBySessionId(session.getId());
				}
				securityContextLogoutHandler.logout(request, response, (Authentication) oidcLogout.getPrincipal());
			}
		};
		oidcLogoutSuccessHandler.setLogoutHandler(oidcLogoutHandler);
		AuthenticationSuccessHandler realmAwareOidcLogoutSuccessHandler = (request, response, authentication) -> {
			if (authentication instanceof OidcLogoutAuthenticationToken oidcLogout
					&& !StringUtils.hasText(oidcLogout.getPostLogoutRedirectUri())) {
				oidcLogoutHandler.logout(request, response, authentication);
				String realmName = RealmContext.currentOptional()
						.map(Realm::name)
						.orElse(Realm.MASTER_NAME);
				response.sendRedirect(request.getContextPath() + "/realms/" + realmName + "/login?logout");
				return;
			}
			oidcLogoutSuccessHandler.onAuthenticationSuccess(request, response, authentication);
		};

		http.oauth2AuthorizationServer(authorizationServer -> {
			authorizationServer.clientAuthentication(clientAuthentication -> clientAuthentication
					.authenticationConverter(new DeviceClientAuthenticationConverter())
					.authenticationProvider(new DeviceClientAuthenticationProvider(registeredClientRepository))
					.authenticationProviders(providers -> {
						for (int i = 0; i < providers.size(); i++) {
							var provider = providers.get(i);
							if (provider instanceof ClientSecretAuthenticationProvider secretProvider) {
								secretProvider.setPasswordEncoder(multiHashPasswordEncoder);
							}
							else if (provider instanceof JwtClientAssertionAuthenticationProvider jwtProvider) {
								jwtProvider.setJwtDecoderFactory(jwtAssertionDecoderFactory);
							}
							else if (provider instanceof X509ClientCertificateAuthenticationProvider) {
								providers.set(i, x509Provider);
							}
						}
					})
			);
			authorizationServer.authorizationEndpoint(authorizationEndpoint -> authorizationEndpoint
					.consentPage("/oauth2/consent")
					.authenticationProviders(providers -> {
						var validator = OAuth2AuthorizationCodeRequestAuthenticationValidator.DEFAULT_REDIRECT_URI_VALIDATOR
								.andThen(new WardenAuthorizationCodeRequestResourceAndScopeValidator(resourceServerService))
								.andThen(new WardenAuthorizationCodeRequestOrganizationValidator(clientService, organizationLookup));
						for (var provider : providers) {
							if (provider instanceof OAuth2AuthorizationCodeRequestAuthenticationProvider authCodeRequestProvider) {
								authCodeRequestProvider.setAuthenticationValidator(validator);
							}
						}
					})
			);
			authorizationServer.tokenEndpoint(tokenEndpoint -> tokenEndpoint
					.authenticationProviders(providers -> {
						var clientCredsValidator =
								new WardenClientCredentialsResourceAndScopeValidator(
										resourceServerService, clientService, organizationLookup);
						for (int i = 0; i < providers.size(); i++) {
							var provider = providers.get(i);
							if (provider instanceof OAuth2ClientCredentialsAuthenticationProvider clientCredsProvider) {
								clientCredsProvider.setAuthenticationValidator(clientCredsValidator);
								providers.set(i, new ResourceAwareTokenEndpointProviders.ClientCredentialsCleanupWrapper(
										clientCredsProvider));
							}
							else if (provider instanceof OAuth2AuthorizationCodeAuthenticationProvider authCodeProvider) {
								providers.set(i, new ResourceAwareTokenEndpointProviders.AuthorizationCodeResourceProvider(
										authCodeProvider, authorizationService, resourceServerService,
										clientService, organizationLookup));
							}
							else if (provider instanceof OAuth2RefreshTokenAuthenticationProvider refreshProvider) {
								providers.set(i, new ResourceAwareTokenEndpointProviders.RefreshTokenResourceProvider(
										refreshProvider, authorizationService, resourceServerService,
										clientService, organizationLookup, refreshTokenReuseService));
							}
							else if (provider instanceof OAuth2DeviceCodeAuthenticationProvider deviceCodeProvider) {
								providers.set(i, new DeviceCodeTokenProvider(
										deviceCodeProvider,
										authorizationService,
										wardenAuthorizationService,
										jwtEncoder,
										jwtTokenCustomizer
								));
							}
						}
					})
			);
			authorizationServer.deviceAuthorizationEndpoint(deviceAuthorization -> deviceAuthorization
					.verificationUri("/oauth2/device_verification")
					.deviceAuthorizationResponseHandler(AuthorizationServerConfiguration::sendRealmDeviceAuthorizationResponse)
					.authenticationProviders(providers -> {
						var userCodeGenerator = OAuth2DeviceCodeSupport.createUserCodeGenerator();
						for (int i = 0; i < providers.size(); i++) {
							if (providers.get(i) instanceof OAuth2DeviceAuthorizationRequestAuthenticationProvider deviceAuthProvider) {
								deviceAuthProvider.setUserCodeGenerator(userCodeGenerator);
								providers.set(i, new DeviceCodeTokenProvider.DeviceAuthorizationRequestProvider(
										deviceAuthProvider, authorizationService));
							}
						}
					})
			);
			authorizationServer.authorizationServerMetadataEndpoint(metadataEndpoint -> metadataEndpoint
					.authorizationServerMetadataCustomizer(builder -> builder.grantTypes(grantTypes -> {
						if (!grantTypes.contains(AuthorizationGrantType.DEVICE_CODE.getValue())) {
							grantTypes.add(AuthorizationGrantType.DEVICE_CODE.getValue());
						}
					}))
			);
			authorizationServer.oidc(oidc -> oidc
					.providerConfigurationEndpoint(providerConfiguration -> providerConfiguration
							.providerConfigurationCustomizer(builder -> {
								builder.idTokenSigningAlgorithms(algs -> {
									algs.clear();
									algs.addAll(JwkKey.SUPPORTED_ALGORITHMS);
								});
								builder.grantTypes(grantTypes -> {
									if (!grantTypes.contains(AuthorizationGrantType.DEVICE_CODE.getValue())) {
										grantTypes.add(AuthorizationGrantType.DEVICE_CODE.getValue());
									}
								});
								builder.scopes(scopes -> {
									for (String supportedScope : List.of(
											OidcScopes.PROFILE,
											OidcScopes.EMAIL,
											GROUPS_SCOPE
									)) {
										if (!scopes.contains(supportedScope)) {
											scopes.add(supportedScope);
										}
									}
								});
								builder.claims(metadata -> {
									metadata.put("backchannel_logout_supported", true);
									metadata.put("backchannel_logout_session_supported", true);
									metadata.put("request_parameter_supported", false);
									metadata.put("request_uri_parameter_supported", false);
									@SuppressWarnings("unchecked")
									List<String> claimsSupported = (List<String>) metadata.computeIfAbsent(
											"claims_supported",
											ignored -> new ArrayList<>(List.of(StandardClaimNames.SUB))
									);
									for (String supportedClaim : List.of(
											StandardClaimNames.EMAIL,
											StandardClaimNames.EMAIL_VERIFIED,
											StandardClaimNames.NAME,
											StandardClaimNames.GIVEN_NAME,
											StandardClaimNames.FAMILY_NAME,
											StandardClaimNames.PREFERRED_USERNAME,
											"sid",
											IdTokenClaimNames.AMR,
											ROLES_CLAIM,
											GROUPS_CLAIM,
											ORG_ID_CLAIM,
											ORG_NAME_CLAIM,
											ORG_ROLES_CLAIM
									)) {
										if (!claimsSupported.contains(supportedClaim)) {
											claimsSupported.add(supportedClaim);
										}
									}
								});
							})
					)
					.userInfoEndpoint(userInfo -> userInfo
							.userInfoMapper(oidcUserInfoMapper(groupService, clientService, userService, permissionService, organizationLookup))
					)
					.logoutEndpoint(logout -> logout
							.authenticationProviders(providers -> {
								WardenOidcLogoutAuthenticationProvider wardenLogoutProvider =
										new WardenOidcLogoutAuthenticationProvider(
												registeredClientRepository,
												authorizationService,
												userSessionService
										);
								for (int i = 0; i < providers.size(); i++) {
									if (providers.get(i) instanceof org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationProvider) {
										providers.set(i, wardenLogoutProvider);
									}
								}
							})
							.logoutResponseHandler(realmAwareOidcLogoutSuccessHandler)
					)
			);
			RequestMatcher endpointsMatcher = authorizationServer.getEndpointsMatcher();
			RequestMatcher realmEndpointsMatcher = new AndRequestMatcher(
					oauth2RealmEndpoints,
					endpointsMatcher,
					new org.springframework.security.web.util.matcher.NegatedRequestMatcher(deviceVerificationEndpoint)
			);
			http.securityMatcher(new OrRequestMatcher(realmEndpointsMatcher, corsPreflightMatcher));
		});

		RealmPrincipalEnforcementFilter realmPrincipalEnforcementFilter =
				new RealmPrincipalEnforcementFilter(interactiveOAuth2Endpoints, requestCache);
		UserSessionRevocationFilter sessionRevocationFilter =
				new UserSessionRevocationFilter(userSessionService, interactiveOAuth2Endpoints);
		MfaEnforcementFilter mfaEnforcementFilter =
				new MfaEnforcementFilter(
						realmService,
						totpMfaService,
						emailMfaService,
						passkeyService,
						adminAccessService,
						interactiveOAuth2Endpoints
				);
		OAuth2AuthorizationErrorRedirector errorRedirector =
				new OAuth2AuthorizationErrorRedirector(clientService);
		OidcAuthorizeRequestFilter oidcAuthorizeRequestFilter =
				new OidcAuthorizeRequestFilter(clientService, authorizationConsentService, errorRedirector, requestCache);
		RealmConsentRedirectFilter realmConsentRedirectFilter = new RealmConsentRedirectFilter();
		OrganizationAuthorizationContextFilter orgAuthContextFilter =
				new OrganizationAuthorizationContextFilter(clientService, organizationAuthContextService, requestCache);
		NonVerifiableCallbackConfirmationFilter callbackConfirmationFilter =
				new NonVerifiableCallbackConfirmationFilter(clientService);

		http.requestCache(cache -> cache.requestCache(requestCache));
		http.cors(cors -> cors.configurationSource(wardenOAuth2CorsConfigurationSource(clientService)));
		http.headers(headers -> headers
				.contentSecurityPolicy(csp -> csp.policyDirectives(SecurityHeaderConstants.OAUTH2_CONTENT_SECURITY_POLICY))
				.referrerPolicy(referrer -> referrer
						.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER))
				.contentTypeOptions(Customizer.withDefaults())
				.frameOptions(HeadersConfigurer.FrameOptionsConfig::deny)
				.permissionsPolicyHeader(permissions -> permissions.policy(SecurityHeaderConstants.PERMISSIONS_POLICY))
		);
		http.addFilterBefore(rateLimitingFilter, SecurityContextHolderFilter.class);
		http.addFilterBefore(ipBlockEnforcementFilter, SecurityContextHolderFilter.class);
		http.addFilterAfter(realmPrincipalEnforcementFilter, SecurityContextHolderFilter.class);
		http.addFilterAfter(sessionRevocationFilter, RealmPrincipalEnforcementFilter.class);
		http.addFilterAfter(mfaEnforcementFilter, UserSessionRevocationFilter.class);
		http.addFilterAfter(oidcAuthorizeRequestFilter, MfaEnforcementFilter.class);
		http.addFilterAfter(realmConsentRedirectFilter, OidcAuthorizeRequestFilter.class);
		http.addFilterAfter(orgAuthContextFilter, RealmConsentRedirectFilter.class);
		http.addFilterAfter(callbackConfirmationFilter, OrganizationAuthorizationContextFilter.class);
		http.authorizeHttpRequests(authorize -> authorize
				.requestMatchers(corsPreflightMatcher).permitAll()
				.requestMatchers("/realms/{realm}/oauth2/authorize")
				.access((authenticationSupplier, context) ->
						new AuthorizationDecision(matchesCurrentRealm(authenticationSupplier.get()))
				)
				.anyRequest().authenticated()
		);
		RequestMatcher userinfoMatcher = paths.matcher("/realms/{realm}/userinfo");
		http.oauth2ResourceServer(resourceServer -> resourceServer
				.bearerTokenResolver(userinfoAwareBearerTokenResolver(userinfoMatcher))
				.jwt(Customizer.withDefaults())
		);
		http.exceptionHandling(exceptions -> exceptions
				.defaultAuthenticationEntryPointFor(
						(request, response, authException) -> {
							String realmName = RealmContext.currentOptional()
									.map(Realm::name)
									.orElse(Realm.MASTER_NAME);
							HtmxRedirectSupport.sendRedirect(
									request, response, request.getContextPath() + "/realms/" + realmName + "/login");
						},
						new OrRequestMatcher(createHtmlRequestMatcher(), interactiveOAuth2Endpoints)
				)
		);

		return http.build();
	}

	@Bean
	AuthorizationServerSettings authorizationServerSettings() {
		return AuthorizationServerSettings.builder()
				.multipleIssuersAllowed(true)
				.build();
	}

	@Bean
	JwtEncoder jwtEncoder(
			JWKSource<SecurityContext> jwkSource,
			JwkKeyService jwkKeyService,
			ObjectProvider<MeterRegistry> meterRegistryProvider
	) {
		return new WardenJwtEncoder(jwkSource, jwkKeyService, meterRegistryProvider.getIfAvailable());
	}

	@Bean
	JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
		return new WardenJwtDecoder(jwkSource);
	}

	private static CorsConfigurationSource wardenOAuth2CorsConfigurationSource(OAuth2ClientService clientService) {
		return request -> {
			Realm realm = RealmContext.currentOptional().orElse(null);
			if (realm == null) {
				return null;
			}
			String normalizedPath = ProtectedEndpointMatcher.extractNormalizedPath(request);
			String realmPrefix = "/realms/" + realm.name();
			boolean isPublicMetadataOrJwks =
					(realmPrefix + "/.well-known/openid-configuration").equals(normalizedPath)
							|| ("/.well-known/oauth-authorization-server" + realmPrefix).equals(normalizedPath)
							|| (realmPrefix + "/oauth2/jwks").equals(normalizedPath);
			if (isPublicMetadataOrJwks) {
				CorsConfiguration config = new CorsConfiguration();
				config.setAllowedOrigins(List.of("*"));
				config.setAllowedMethods(List.of("GET", "HEAD", "OPTIONS"));
				config.setAllowedHeaders(List.of(
						"Accept", "Content-Type", "Cache-Control", "Pragma", "If-None-Match", "If-Modified-Since"));
				config.setAllowCredentials(false);
				config.setMaxAge(3600L);
				return config;
			}
			boolean isCorsEndpoint =
					(realmPrefix + "/oauth2/token").equals(normalizedPath)
							|| (realmPrefix + "/userinfo").equals(normalizedPath)
							|| (realmPrefix + "/oauth2/revoke").equals(normalizedPath)
							|| (realmPrefix + "/oauth2/introspect").equals(normalizedPath)
							|| (realmPrefix + "/oauth2/device_authorization").equals(normalizedPath);
			if (!isCorsEndpoint) {
				return null;
			}
			String origin = request.getHeader(HttpHeaders.ORIGIN);
			if (origin == null || origin.isBlank()) {
				return null;
			}
			String normalizedOrigin = normalizeCorsOrigin(origin);
			if (normalizedOrigin == null
					|| !clientService.findAllowedWebOriginsByRealm(realm.id()).contains(normalizedOrigin)) {
				return new CorsConfiguration();
			}
			CorsConfiguration config = new CorsConfiguration();
			config.setAllowedOrigins(List.of(origin));
			config.setAllowedMethods(List.of("GET", "POST", "OPTIONS"));
			config.setAllowedHeaders(List.of(
					"Authorization", "Content-Type", "Accept", "Cache-Control", "Pragma", "X-Requested-With"));
			config.setAllowCredentials(false);
			config.setMaxAge(3600L);
			return config;
		};
	}

	private static @Nullable String normalizeCorsOrigin(@Nullable String rawOrigin) {
		if (rawOrigin == null || rawOrigin.isBlank()) {
			return null;
		}
		String trimmed = rawOrigin.trim();
		while (trimmed.endsWith("/")) {
			trimmed = trimmed.substring(0, trimmed.length() - 1);
		}
		try {
			URI uri = URI.create(trimmed);
			if (!uri.isAbsolute() || uri.getScheme() == null || uri.getHost() == null) {
				return null;
			}
			String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
			String host = uri.getHost().toLowerCase(Locale.ROOT);
			int port = uri.getPort();
			return port == -1
					? scheme + "://" + host
					: scheme + "://" + host + ":" + port;
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
	}

	OAuth2TokenCustomizer<JwtEncodingContext> jwtTokenCustomizer(GroupService groupService) {
		return jwtTokenCustomizer(groupService, null, null, null);
	}

	OAuth2TokenCustomizer<JwtEncodingContext> jwtTokenCustomizer(
			GroupService groupService,
			@Nullable OrganizationLookup organizationLookup
	) {
		return jwtTokenCustomizer(groupService, null, null, organizationLookup);
	}

	OAuth2TokenCustomizer<JwtEncodingContext> jwtTokenCustomizer(
			GroupService groupService,
			@Nullable UserService userService,
			@Nullable OrganizationLookup organizationLookup
	) {
		return jwtTokenCustomizer(groupService, userService, null, organizationLookup);
	}

	@Bean
	OAuth2TokenCustomizer<JwtEncodingContext> jwtTokenCustomizer(
			GroupService groupService,
			@Nullable UserService userService,
			@Nullable PermissionService permissionService,
			@Nullable OrganizationLookup organizationLookup
	) {
		return context -> {
			boolean isAccessToken = OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType());
			boolean isIdToken = context.getTokenType() != null
					&& OidcParameterNames.ID_TOKEN.equals(context.getTokenType().getValue());
			if (!isAccessToken && !isIdToken) {
				return;
			}
			if (isAccessToken) {
				ResourceGrantContext.ResolvedResourceGrant resourceGrant = ResourceGrantContext.current();
				if (resourceGrant != null && !resourceGrant.audiences().isEmpty()) {
					context.getClaims().audience(new ArrayList<>(resourceGrant.audiences()));
					if (resourceGrant.accessTokenTtlSeconds() != null) {
						Instant issuedAt = context.getClaims().build().getIssuedAt();
						Instant base = issuedAt != null ? issuedAt : Instant.now();
						context.getClaims().expiresAt(base.plusSeconds(resourceGrant.accessTokenTtlSeconds()));
					}
				}
			}
			OrganizationGrantContext.ResolvedOrganizationGrant orgGrant = OrganizationGrantContext.current();
			List<ClaimTemplateRule> claimTemplates = resolveClaimTemplates(context);
			if (isAccessToken
					&& AuthorizationGrantType.CLIENT_CREDENTIALS.equals(context.getAuthorizationGrantType())
					&& context.getRegisteredClient() != null) {
				context.getClaims().claim(OAuth2TokenClaims.CLIENT_ID_CLAIM, context.getRegisteredClient().getClientId());
				context.getClaims().claim(OAuth2TokenClaims.GRANT_TYPE_CLAIM, OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS);
				if (ResourceGrantContext.current() == null
						&& WardenSystemScopes.containsAdminApiScope(context.getAuthorizedScopes())) {
					context.getClaims().audience(List.of(WardenSystemScopes.ADMIN_API_AUDIENCE));
				}
				if (orgGrant != null) {
					context.getClaims().claim(ORG_ID_CLAIM, orgGrant.orgPublicId());
					context.getClaims().claim(ORG_NAME_CLAIM, orgGrant.orgName());
				}
				if (!claimTemplates.isEmpty()) {
					ClaimTemplateEvaluator.applyRules(
							claimTemplates,
							true,
							false,
							ClaimTemplateEvaluator.ClaimResolutionContext.forClientCredentials(orgGrant),
							context.getClaims()::claim
					);
				}
				return;
			}
			if (context.getPrincipal() != null
					&& context.getPrincipal().getPrincipal() instanceof WardenUserDetails userDetails) {
				if (isIdToken && context.getAuthorization() != null) {
					Object sidAttr = context.getAuthorization()
							.getAttribute(WardenOAuth2AuthorizationService.OIDC_SID_ATTRIBUTE);
					if (sidAttr instanceof String oidcSid && StringUtils.hasText(oidcSid)) {
						context.getClaims().claim("sid", oidcSid);
					}
					Object authTimeAttr = context.getAuthorization()
							.getAttribute(WardenOAuth2AuthorizationService.OIDC_AUTH_TIME_ATTRIBUTE);
					if (authTimeAttr instanceof String authTimeStr && StringUtils.hasText(authTimeStr)) {
						try {
							context.getClaims().claim(
									IdTokenClaimNames.AUTH_TIME,
									Date.from(Instant.ofEpochSecond(Long.parseLong(authTimeStr)))
							);
						}
						catch (NumberFormatException ignored) {
							// Ignore malformed auth_time attribute
						}
					}
					else if (authTimeAttr instanceof Number authTimeEpochSeconds) {
						context.getClaims().claim(
								IdTokenClaimNames.AUTH_TIME,
								Date.from(Instant.ofEpochSecond(authTimeEpochSeconds.longValue()))
						);
					}
					else if (authTimeAttr instanceof Instant authTimeInstant) {
						context.getClaims().claim(
								IdTokenClaimNames.AUTH_TIME,
								Date.from(Instant.ofEpochSecond(authTimeInstant.getEpochSecond()))
						);
					}
					Object amrAttr = context.getAuthorization()
							.getAttribute(WardenOAuth2AuthorizationService.OIDC_AMR_ATTRIBUTE);
					if (amrAttr instanceof String amrStr && StringUtils.hasText(amrStr)) {
						List<String> amrValues = new ArrayList<>();
						for (String part : amrStr.split(",")) {
							String trimmed = part.trim();
							if (!trimmed.isEmpty() && !amrValues.contains(trimmed)) {
								amrValues.add(trimmed);
							}
						}
						if (!amrValues.isEmpty()) {
							context.getClaims().claim(IdTokenClaimNames.AMR, amrValues);
						}
					}
				}
				com.yigitucun.warden.realm.domain.SubFormat subFormat = RealmContext.currentOptional()
						.map(Realm::subFormat)
						.orElse(com.yigitucun.warden.realm.domain.SubFormat.USERNAME);
				if (subFormat == com.yigitucun.warden.realm.domain.SubFormat.UUID) {
					context.getClaims().subject(userDetails.getUserId().toString());
				}
				Set<String> authorizedScopes = context.getAuthorizedScopes();
				boolean hasGroupsScope = authorizedScopes != null
						&& authorizedScopes.contains(GROUPS_SCOPE);
				boolean hasEmailScope = authorizedScopes != null
						&& authorizedScopes.contains(OidcScopes.EMAIL);
				boolean hasProfileScope = authorizedScopes != null
						&& authorizedScopes.contains(OidcScopes.PROFILE);
				boolean templateNeedsUser = !claimTemplates.isEmpty()
						&& ClaimTemplateEvaluator.needsUser(claimTemplates, isAccessToken, isIdToken);
				boolean templateNeedsGroups = !claimTemplates.isEmpty()
						&& ClaimTemplateEvaluator.needsGroups(claimTemplates, isAccessToken, isIdToken);
				boolean templateNeedsPermissions = !claimTemplates.isEmpty()
						&& ClaimTemplateEvaluator.needsPermissions(claimTemplates, isAccessToken, isIdToken);
				boolean needUser = userService != null && (hasEmailScope || hasProfileScope || templateNeedsUser);
				boolean clientIncludesGroups = context.getRegisteredClient() != null
						&& Boolean.TRUE.equals(context.getRegisteredClient().getClientSettings()
								.getSetting(WardenRegisteredClientRepository.SETTING_INCLUDE_GROUPS_CLAIM));
				boolean includeGroups = hasGroupsScope || clientIncludesGroups;
				boolean loadGroups = includeGroups || templateNeedsGroups;
				boolean loadPermissions = permissionService != null && (isAccessToken || templateNeedsPermissions);

				TokenClaimsSnapshot claimsSnapshot = resolveRequestScopedTokenClaims(
						groupService,
						userService,
						permissionService,
						userDetails.getRealmId(),
						userDetails.getUserId(),
						loadGroups,
						needUser,
						loadPermissions
				);
				if ((hasEmailScope || hasProfileScope) && claimsSnapshot.user() != null) {
					applyStandardUserClaims(
							claimsSnapshot.user(),
							hasEmailScope,
							hasProfileScope,
							context.getClaims()::claim
					);
				}
				context.getClaims().claim(ROLES_CLAIM, new ArrayList<>(claimsSnapshot.roles()));
				// Include "permissions" on Access Tokens ONLY when the user has at least 1 effective permission.
				// Never add "permissions" to ID Tokens by default.
				if (isAccessToken && claimsSnapshot.permissions() != null && !claimsSnapshot.permissions().isEmpty()) {
					context.getClaims().claim(PERMISSIONS_CLAIM, new ArrayList<>(claimsSnapshot.permissions()));
				}
				if (includeGroups && claimsSnapshot.groups() != null) {
					context.getClaims().claim(GROUPS_CLAIM, new ArrayList<>(claimsSnapshot.groups()));
				}
				if (orgGrant != null) {
					context.getClaims().claim(ORG_ID_CLAIM, orgGrant.orgPublicId());
					context.getClaims().claim(ORG_NAME_CLAIM, orgGrant.orgName());
					context.getClaims().claim(ORG_ROLES_CLAIM, new ArrayList<>(orgGrant.orgRoles()));
				}
				if (!claimTemplates.isEmpty()) {
					ClaimTemplateEvaluator.ClaimResolutionContext resolutionContext =
							new ClaimTemplateEvaluator.ClaimResolutionContext(
									true,
									claimsSnapshot.user(),
									claimsSnapshot.roles(),
									claimsSnapshot.groups(),
									claimsSnapshot.permissions(),
									orgGrant
							);
					ClaimTemplateEvaluator.applyRules(
							claimTemplates,
							isAccessToken,
							isIdToken,
							resolutionContext,
							context.getClaims()::claim
					);
				}
			}
		};
	}

	private static TokenClaimsSnapshot resolveRequestScopedTokenClaims(
			GroupService groupService,
			@Nullable UserService userService,
			@Nullable PermissionService permissionService,
			UUID realmId,
			UUID userId,
			boolean includeGroups,
			boolean includeUser,
			boolean includePermissions
	) {
		RequestAttributes requestAttributes = RequestContextHolder.getRequestAttributes();
		if (requestAttributes == null) {
			List<String> roles = groupService.findEffectiveRoleNamesByUser(realmId, userId);
			List<String> groups = includeGroups ? groupService.findGroupNamesByUser(realmId, userId) : null;
			User user = (includeUser && userService != null) ? userService.findById(realmId, userId).orElse(null) : null;
			List<String> permissions = (includePermissions && permissionService != null)
					? permissionService.findEffectivePermissionNamesByUser(realmId, userId)
					: null;
			return new TokenClaimsSnapshot(roles, groups, includeUser && userService != null, user, permissions);
		}
		@SuppressWarnings("unchecked")
		Map<ResolvedUserPrincipal, TokenClaimsSnapshot> cache = (Map<ResolvedUserPrincipal, TokenClaimsSnapshot>)
				requestAttributes.getAttribute(REQUEST_TOKEN_CLAIMS_ATTRIBUTE, RequestAttributes.SCOPE_REQUEST);
		if (cache == null) {
			cache = new HashMap<>(4);
			requestAttributes.setAttribute(REQUEST_TOKEN_CLAIMS_ATTRIBUTE, cache, RequestAttributes.SCOPE_REQUEST);
		}
		ResolvedUserPrincipal key = new ResolvedUserPrincipal(realmId, userId);
		TokenClaimsSnapshot cached = cache.get(key);
		if (cached == null) {
			List<String> roles = groupService.findEffectiveRoleNamesByUser(realmId, userId);
			List<String> groups = includeGroups ? groupService.findGroupNamesByUser(realmId, userId) : null;
			boolean loadUser = includeUser && userService != null;
			User user = loadUser ? userService.findById(realmId, userId).orElse(null) : null;
			List<String> permissions = (includePermissions && permissionService != null)
					? permissionService.findEffectivePermissionNamesByUser(realmId, userId)
					: null;
			cached = new TokenClaimsSnapshot(roles, groups, loadUser, user, permissions);
			cache.put(key, cached);
			return cached;
		}
		boolean updated = false;
		List<String> groups = cached.groups();
		boolean userLoaded = cached.userLoaded();
		User user = cached.user();
		List<String> permissions = cached.permissions();
		if (includeGroups && groups == null) {
			groups = groupService.findGroupNamesByUser(realmId, userId);
			updated = true;
		}
		if (includeUser && userService != null && !userLoaded) {
			user = userService.findById(realmId, userId).orElse(null);
			userLoaded = true;
			updated = true;
		}
		if (includePermissions && permissionService != null && permissions == null) {
			permissions = permissionService.findEffectivePermissionNamesByUser(realmId, userId);
			updated = true;
		}
		if (updated) {
			cached = new TokenClaimsSnapshot(cached.roles(), groups, userLoaded, user, permissions);
			cache.put(key, cached);
		}
		return cached;
	}

	private static void applyStandardUserClaims(
			User user,
			boolean includeEmail,
			boolean includeProfile,
			java.util.function.BiConsumer<String, Object> target
	) {
		if (includeEmail) {
			if (StringUtils.hasText(user.email())) {
				target.accept(StandardClaimNames.EMAIL, user.email());
			}
			target.accept(StandardClaimNames.EMAIL_VERIFIED, user.emailVerified());
		}
		if (includeProfile) {
			String firstName = StringUtils.hasText(user.firstName()) ? user.firstName().trim() : null;
			String lastName = StringUtils.hasText(user.lastName()) ? user.lastName().trim() : null;
			String fullName;
			if (firstName != null && lastName != null) {
				fullName = firstName + " " + lastName;
			}
			else if (firstName != null) {
				fullName = firstName;
			}
			else if (lastName != null) {
				fullName = lastName;
			}
			else {
				fullName = user.username();
			}
			target.accept(StandardClaimNames.NAME, fullName);
			target.accept(StandardClaimNames.PREFERRED_USERNAME, user.username());
			if (firstName != null) {
				target.accept(StandardClaimNames.GIVEN_NAME, firstName);
			}
			if (lastName != null) {
				target.accept(StandardClaimNames.FAMILY_NAME, lastName);
			}
		}
	}

	private record TokenClaimsSnapshot(
			List<String> roles,
			@Nullable List<String> groups,
			boolean userLoaded,
			@Nullable User user,
			@Nullable List<String> permissions
	) {
	}

	private static Function<OidcUserInfoAuthenticationContext, OidcUserInfo> oidcUserInfoMapper(
			GroupService groupService,
			OAuth2ClientService clientService,
			UserService userService,
			@Nullable PermissionService permissionService,
			@Nullable OrganizationLookup organizationLookup
	) {
		return context -> {
			OAuth2Authorization authorization = context.getAuthorization();
			Map<String, Object> claims = new LinkedHashMap<>();

			OAuth2Authorization.Token<OAuth2AccessToken> accessToken = authorization.getAccessToken();
			Set<String> grantedScopes = context.getAccessToken().getScopes();
			OAuth2Authorization.Token<OidcIdToken> idToken = authorization.getToken(OidcIdToken.class);
			if (accessToken != null && accessToken.getClaims() != null
					&& accessToken.getClaims().get(StandardClaimNames.SUB) != null) {
				claims.put(StandardClaimNames.SUB, accessToken.getClaims().get(StandardClaimNames.SUB));
			}
			else if (idToken != null && idToken.getClaims() != null
					&& idToken.getClaims().get(StandardClaimNames.SUB) != null) {
				claims.put(StandardClaimNames.SUB, idToken.getClaims().get(StandardClaimNames.SUB));
			}

			if (idToken != null && idToken.getClaims() != null) {
				copyStandardScopeClaims(idToken.getClaims(), grantedScopes, claims);
			}
			else if (accessToken != null && accessToken.getClaims() != null) {
				copyStandardScopeClaims(accessToken.getClaims(), grantedScopes, claims);
			}

			ResolvedUserPrincipal resolvedUser = resolveUserPrincipal(authorization, userService);
			if (!claims.containsKey(StandardClaimNames.SUB)) {
				com.yigitucun.warden.realm.domain.SubFormat subFormat = RealmContext.currentOptional()
						.map(Realm::subFormat)
						.orElse(com.yigitucun.warden.realm.domain.SubFormat.USERNAME);
				if (resolvedUser != null && subFormat == com.yigitucun.warden.realm.domain.SubFormat.UUID) {
					claims.put(StandardClaimNames.SUB, resolvedUser.userId().toString());
				}
				else {
					claims.put(StandardClaimNames.SUB, authorization.getPrincipalName());
				}
			}
			if (resolvedUser != null) {
				boolean needEmail = grantedScopes.contains(OidcScopes.EMAIL)
						&& (!claims.containsKey(StandardClaimNames.EMAIL)
								|| !claims.containsKey(StandardClaimNames.EMAIL_VERIFIED));
				boolean needProfile = grantedScopes.contains(OidcScopes.PROFILE)
						&& (!claims.containsKey(StandardClaimNames.NAME)
								|| !claims.containsKey(StandardClaimNames.PREFERRED_USERNAME));
				if (needEmail || needProfile) {
					userService.findById(resolvedUser.realmId(), resolvedUser.userId())
							.ifPresent(user -> applyStandardUserClaims(user, needEmail, needProfile, claims::putIfAbsent));
				}

				List<String> roles = groupService.findEffectiveRoleNamesByUser(
						resolvedUser.realmId(),
						resolvedUser.userId()
				);
				claims.put(ROLES_CLAIM, new ArrayList<>(roles));

				OAuth2Client oauth2Client = resolveOAuth2Client(
						resolvedUser.realmId(),
						authorization.getRegisteredClientId(),
						clientService
				);
				List<ClaimTemplateRule> claimTemplates = oauth2Client != null
						? oauth2Client.claimTemplates()
						: List.of();
				boolean hasGroupsScope = grantedScopes.contains(GROUPS_SCOPE)
						|| authorization.getAuthorizedScopes().contains(GROUPS_SCOPE);
				boolean includeGroups = hasGroupsScope || (oauth2Client != null && oauth2Client.includeGroupsClaim());
				boolean templateNeedsGroups = !claimTemplates.isEmpty()
						&& ClaimTemplateEvaluator.needsGroups(claimTemplates, false, true);
				List<String> groups = null;
				if (includeGroups || templateNeedsGroups) {
					groups = groupService.findGroupNamesByUser(
							resolvedUser.realmId(),
							resolvedUser.userId()
					);
					if (includeGroups) {
						claims.put(GROUPS_CLAIM, new ArrayList<>(groups));
					}
				}

				OrganizationGrantContext.ResolvedOrganizationGrant orgGrant = null;
				if (organizationLookup != null) {
					OAuth2AuthorizationRequest authRequest =
							authorization.getAttribute(OAuth2AuthorizationRequest.class.getName());
					Optional<String> orgIdentifierOpt = Optional.empty();
					if (authRequest != null) {
						try {
							orgIdentifierOpt = OrganizationParameterSupport.extractOrganization(
									authRequest.getAdditionalParameters());
						}
						catch (OrganizationParameterSupport.InvalidOrganizationParameterException ignored) {
							orgIdentifierOpt = Optional.empty();
						}
					}
					if (orgIdentifierOpt.isPresent()) {
						Optional<Organization> orgOpt = organizationLookup.findByIdentifier(
								resolvedUser.realmId(),
								orgIdentifierOpt.get()
						);
						if (orgOpt.isPresent()
								&& organizationLookup.isEffectiveMember(
										resolvedUser.realmId(),
										orgOpt.get().id(),
										resolvedUser.userId())) {
							Organization org = orgOpt.get();
							List<String> orgRoles = organizationLookup.findEffectiveOrgRoleNames(
									resolvedUser.realmId(),
									org.id(),
									resolvedUser.userId()
							);
							orgGrant = new OrganizationGrantContext.ResolvedOrganizationGrant(
									org.id(),
									org.publicId(),
									org.name(),
									orgRoles
							);
							claims.put(ORG_ID_CLAIM, org.publicId());
							claims.put(ORG_NAME_CLAIM, org.name());
							claims.put(ORG_ROLES_CLAIM, new ArrayList<>(orgRoles));
						}
					}
				}

				if (!claimTemplates.isEmpty()) {
					boolean templateNeedsUser = ClaimTemplateEvaluator.needsUser(claimTemplates, false, true);
					User templateUser = templateNeedsUser
							? userService.findById(resolvedUser.realmId(), resolvedUser.userId()).orElse(null)
							: null;
					boolean templateNeedsPermissions = permissionService != null
							&& ClaimTemplateEvaluator.needsPermissions(claimTemplates, false, true);
					List<String> templatePermissions = templateNeedsPermissions
							? permissionService.findEffectivePermissionNamesByUser(resolvedUser.realmId(), resolvedUser.userId())
							: null;
					ClaimTemplateEvaluator.ClaimResolutionContext resolutionContext =
							new ClaimTemplateEvaluator.ClaimResolutionContext(
									true,
									templateUser,
									roles,
									groups,
									templatePermissions,
									orgGrant
							);
					ClaimTemplateEvaluator.applyRules(
							claimTemplates,
							false,
							true,
							resolutionContext,
							claims::put
					);
				}
			}

			return new OidcUserInfo(claims);
		};
	}

	private static void copyStandardScopeClaims(
			Map<String, Object> sourceClaims,
			Set<String> grantedScopes,
			Map<String, Object> targetClaims
	) {
		if (grantedScopes.contains(OidcScopes.PROFILE)) {
			copyMatchingClaims(sourceClaims, PROFILE_CLAIMS, targetClaims);
		}
		if (grantedScopes.contains(OidcScopes.EMAIL)) {
			copyMatchingClaims(sourceClaims, EMAIL_CLAIMS, targetClaims);
		}
		if (grantedScopes.contains(OidcScopes.ADDRESS)) {
			copyMatchingClaims(sourceClaims, ADDRESS_CLAIMS, targetClaims);
		}
		if (grantedScopes.contains(OidcScopes.PHONE)) {
			copyMatchingClaims(sourceClaims, PHONE_CLAIMS, targetClaims);
		}
	}

	private static void copyMatchingClaims(
			Map<String, Object> sourceClaims,
			Set<String> claimNames,
			Map<String, Object> targetClaims
	) {
		for (String claimName : claimNames) {
			Object value = sourceClaims.get(claimName);
			if (value != null) {
				targetClaims.put(claimName, value);
			}
		}
	}

	private static @Nullable ResolvedUserPrincipal resolveUserPrincipal(
			OAuth2Authorization authorization,
			UserService userService
	) {
		Object principalAttr = authorization.getAttribute(Principal.class.getName());
		if (principalAttr instanceof Authentication authentication
				&& authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
			return new ResolvedUserPrincipal(userDetails.getRealmId(), userDetails.getUserId());
		}
		return RealmContext.currentOptional()
				.flatMap(realm -> userService.findByUsername(realm.id(), authorization.getPrincipalName())
						.map(user -> new ResolvedUserPrincipal(realm.id(), user.id())))
				.orElse(null);
	}

	private static List<ClaimTemplateRule> resolveClaimTemplates(JwtEncodingContext context) {
		if (context.getRegisteredClient() == null) {
			return List.of();
		}
		Object raw = context.getRegisteredClient().getClientSettings()
				.getSetting(WardenRegisteredClientRepository.SETTING_CLAIM_TEMPLATES_JSON);
		if (raw instanceof String json && !json.isBlank()) {
			return ClaimTemplateCodec.fromJson(json);
		}
		return List.of();
	}

	private static @Nullable OAuth2Client resolveOAuth2Client(
			UUID realmId,
			String registeredClientId,
			OAuth2ClientService clientService
	) {
		if (registeredClientId == null || registeredClientId.isBlank() || clientService == null) {
			return null;
		}
		try {
			UUID clientUuid = UUID.fromString(registeredClientId);
			return clientService.findById(realmId, clientUuid).orElse(null);
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
	}

	private record ResolvedUserPrincipal(UUID realmId, UUID userId) {
	}

	private static void sendRealmDeviceAuthorizationResponse(
			HttpServletRequest request,
			HttpServletResponse response,
			Authentication authentication
	) throws IOException {
		OAuth2DeviceAuthorizationRequestAuthenticationToken deviceAuthToken =
				(OAuth2DeviceAuthorizationRequestAuthenticationToken) authentication;
		OAuth2DeviceCode deviceCode = deviceAuthToken.getDeviceCode();
		OAuth2UserCode userCode = deviceAuthToken.getUserCode();

		String realmName = RealmContext.currentOptional()
				.map(Realm::name)
				.orElse(Realm.MASTER_NAME);
		RedirectUrlBuilder urlBuilder = new RedirectUrlBuilder();
		urlBuilder.setScheme(request.getScheme());
		urlBuilder.setServerName(request.getServerName());
		urlBuilder.setPort(request.getServerPort());
		urlBuilder.setContextPath(request.getContextPath());
		urlBuilder.setPathInfo("/realms/" + realmName + "/oauth2/device_verification");
		String verificationUri = urlBuilder.getUrl();
		String verificationUriComplete = UriComponentsBuilder.fromUriString(verificationUri)
				.queryParam(OAuth2ParameterNames.USER_CODE, userCode.getTokenValue())
				.build()
				.toUriString();

		int intervalSeconds = RealmContext.currentOptional()
				.map(Realm::devicePollingIntervalSeconds)
				.orElse(Realm.DEFAULT_DEVICE_POLLING_INTERVAL_SECONDS);
		OAuth2DeviceAuthorizationResponse deviceAuthorizationResponse =
				OAuth2DeviceAuthorizationResponse.with(deviceCode, userCode)
						.verificationUri(verificationUri)
						.verificationUriComplete(verificationUriComplete)
						.additionalParameters(Map.of("interval", intervalSeconds))
						.build();
		DEVICE_AUTHORIZATION_RESPONSE_CONVERTER.write(
				deviceAuthorizationResponse,
				null,
				new ServletServerHttpResponse(response)
		);
	}

	private static boolean matchesCurrentRealm(@Nullable Authentication authentication) {
		if (authentication == null || !authentication.isAuthenticated()) {
			return false;
		}
		if (!(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			return false;
		}
		return RealmContext.currentOptional()
				.map(realm -> realm.id().equals(userDetails.getRealmId()))
				.orElse(false);
	}

	private static BearerTokenResolver userinfoAwareBearerTokenResolver(RequestMatcher userinfoMatcher) {
		DefaultBearerTokenResolver headerOnlyResolver = new DefaultBearerTokenResolver();
		DefaultBearerTokenResolver formBodyResolver = new DefaultBearerTokenResolver();
		formBodyResolver.setAllowFormEncodedBodyParameter(true);
		formBodyResolver.setAllowUriQueryParameter(false);
		return request -> {
			if (HttpMethod.POST.matches(request.getMethod())
					&& userinfoMatcher.matches(request)
					&& !hasQueryParameter(request.getQueryString(), "access_token")) {
				return formBodyResolver.resolve(request);
			}
			return headerOnlyResolver.resolve(request);
		};
	}

	private static boolean hasQueryParameter(@Nullable String queryString, String paramName) {
		if (!StringUtils.hasText(queryString)) {
			return false;
		}
		for (String pair : queryString.split("&")) {
			int eq = pair.indexOf('=');
			String key = eq >= 0 ? pair.substring(0, eq) : pair;
			if (paramName.equals(key)) {
				return true;
			}
		}
		return false;
	}

	private static RequestMatcher createHtmlRequestMatcher() {
		MediaTypeRequestMatcher requestMatcher = new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
		requestMatcher.setIgnoredMediaTypes(Set.of(MediaType.ALL));
		return requestMatcher;
	}

	private static final class RealmPrincipalEnforcementFilter extends OncePerRequestFilter {

		private final RequestMatcher interactiveEndpoints;
		private final RequestCache requestCache;

		private RealmPrincipalEnforcementFilter(RequestMatcher interactiveEndpoints, RequestCache requestCache) {
			this.interactiveEndpoints = interactiveEndpoints;
			this.requestCache = requestCache;
		}

		@Override
		protected void doFilterInternal(
				HttpServletRequest request,
				HttpServletResponse response,
				FilterChain filterChain
		) throws ServletException, IOException {
			Realm realm = RealmContext.currentOptional().orElse(null);
			Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
			if (realm != null
					&& authentication != null
					&& authentication.isAuthenticated()
					&& authentication.getPrincipal() instanceof WardenUserDetails userDetails
					&& !realm.id().equals(userDetails.getRealmId())) {
				// Clear thread-local context only; never invalidate the user's session in their own realm.
				SecurityContextHolder.clearContext();
				if (this.interactiveEndpoints.matches(request)
						&& !OidcAuthorizeRequestFilter.isPromptNoneRequest(request)) {
					if ("GET".equalsIgnoreCase(request.getMethod())) {
						this.requestCache.saveRequest(request, response);
					}
					response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login");
					return;
				}
			}
			filterChain.doFilter(request, response);
		}

	}

	private static final class RealmConsentRedirectFilter extends OncePerRequestFilter {

		private static final String CONSENT_PATH = "/oauth2/consent";

		@Override
		protected void doFilterInternal(
				HttpServletRequest request,
				HttpServletResponse response,
				FilterChain filterChain
		) throws ServletException, IOException {
			Realm realm = RealmContext.currentOptional().orElse(null);
			String path = request.getRequestURI().substring(request.getContextPath().length());
			if (realm == null || !path.endsWith("/oauth2/authorize")) {
				filterChain.doFilter(request, response);
				return;
			}
			String expectedConsentPath = request.getContextPath() + CONSENT_PATH;
			String realmConsentPath = request.getContextPath() + "/realms/" + realm.name() + CONSENT_PATH;
			HttpServletResponseWrapper wrapper = new HttpServletResponseWrapper(response) {
				@Override
				public void sendRedirect(String location) throws IOException {
					super.sendRedirect(rewriteConsentRedirect(location, request, expectedConsentPath, realmConsentPath));
				}
			};
			filterChain.doFilter(request, wrapper);
		}

		private static String rewriteConsentRedirect(
				String location,
				HttpServletRequest request,
				String expectedConsentPath,
				String realmConsentPath
		) {
			if (location == null || location.isBlank()) {
				return location;
			}
			try {
				URI uri = URI.create(location);
				if (uri.getHost() != null && !uri.getHost().equalsIgnoreCase(request.getServerName())) {
					return location;
				}
				if (!expectedConsentPath.equals(uri.getRawPath())) {
					return location;
				}
				StringBuilder rewritten = new StringBuilder();
				if (uri.getScheme() != null && uri.getRawAuthority() != null) {
					rewritten.append(uri.getScheme()).append("://").append(uri.getRawAuthority());
				}
				rewritten.append(realmConsentPath);
				if (uri.getRawQuery() != null) {
					rewritten.append('?').append(uri.getRawQuery());
				}
				return rewritten.toString();
			}
			catch (IllegalArgumentException ex) {
				return location;
			}
		}

	}

}
