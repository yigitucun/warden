package com.yigitucun.warden.perf;

import java.lang.reflect.Method;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.forwardauth.web.ForwardAuthController;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.idp.application.ExternalOAuthClient;
import com.yigitucun.warden.idp.application.ExternalUserProfile;
import com.yigitucun.warden.idp.application.FederatedIdentityService;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.BrokerAuthorizationRequest;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderPreset;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import com.yigitucun.warden.oauth2.infrastructure.AuthorizationServerConfiguration;
import com.yigitucun.warden.oauth2.infrastructure.WardenOAuth2AuthorizationService;
import com.yigitucun.warden.oauth2.infrastructure.WardenUserDetailsMixin;
import com.yigitucun.warden.ratelimit.infrastructure.CaffeineRateLimiter;
import com.yigitucun.warden.ratelimit.infrastructure.WardenRateLimitProperties;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.application.LoginCompletionResult;
import com.yigitucun.warden.security.application.LoginCompletionService;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.security.web.BrokerLoginController;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenAssets;
import com.yigitucun.warden.web.WardenErrorController;
import com.yigitucun.warden.web.WardenLocalizer;
import com.yigitucun.warden.web.WardenWebModelAdvice;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.jackson.SecurityJacksonModules;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.ModelAndView;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.jsontype.BasicPolymorphicTypeValidator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class Batch3UnitTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-12-24T12:00:00Z");

	@AfterEach
	void tearDown() {
		RequestContextHolder.resetRequestAttributes();
	}

	@Test
	void wardenAssetsComputesDeterministicContentHashAndPreservesFallbackAndQueryStrings() {
		String cssUrl1 = WardenAssets.url("/css/main.css");
		String cssUrl2 = WardenAssets.url("/css/main.css");
		assertThat(cssUrl1).matches("^/css/main\\.css\\?v=[0-9a-f]{10}$");
		assertThat(cssUrl2).isEqualTo(cssUrl1);

		String jsUrl = WardenAssets.url("/js/admin.js");
		assertThat(jsUrl).matches("^/js/admin\\.js\\?v=[0-9a-f]{10}$");

		assertThat(WardenAssets.url("/js/already.js?v=123")).isEqualTo("/js/already.js?v=123");
		assertThat(WardenAssets.url("/js/nonexistent-asset.js")).startsWith("/js/nonexistent-asset.js?v=");
		assertThat(WardenAssets.url(null)).isEmpty();
	}

	@Test
	void webModelAdviceSkipsRestControllersAndRedirectsButPopulatesHtmlAndErrorViews() throws Exception {
		WardenLocalizer localizer = mock(WardenLocalizer.class);
		RealmBrandingService brandingService = mock(RealmBrandingService.class);
		WardenWebModelAdvice advice = new WardenWebModelAdvice(localizer, brandingService);

		Realm acme = new Realm(UUID.randomUUID(), "acme", "Acme", true, FIXED_NOW, FIXED_NOW);
		RealmBranding branding = RealmBranding.defaults(acme.id());
		when(brandingService.getOrDefaults(acme.id())).thenReturn(branding);

		RealmContext.callWith(acme, () -> {
			MockHttpServletRequest request = new MockHttpServletRequest();
			MockHttpServletResponse response = new MockHttpServletResponse();

			// 1. @RestController (even with a non-null ModelAndView) must be skipped
			HandlerMethod restHandler = new HandlerMethod(new DummyRestController(),
					DummyRestController.class.getMethod("endpoint"));
			ModelAndView restMav = new ModelAndView("ignored");
			advice.postHandle(request, response, restHandler, restMav);
			assertThat(restMav.getModelMap()).isEmpty();
			verify(brandingService, never()).getOrDefaults(any());

			// 2. ForwardAuthController (@RestController) must be skipped
			Method forwardAuthMethod = ForwardAuthController.class.getMethod(
					"authenticate", String.class, List.class, List.class,
					org.springframework.security.core.Authentication.class,
					jakarta.servlet.http.HttpServletRequest.class);
			HandlerMethod forwardAuthHandler = new HandlerMethod(mock(ForwardAuthController.class), forwardAuthMethod);
			advice.postHandle(request, response, forwardAuthHandler, null);
			verify(brandingService, never()).getOrDefaults(any());

			// 3. @Controller method annotated with @ResponseBody must be skipped
			HandlerMethod responseBodyHandler = new HandlerMethod(new DummyHtmlController(),
					DummyHtmlController.class.getMethod("jsonBody"));
			ModelAndView jsonMav = new ModelAndView("ignored");
			advice.postHandle(request, response, responseBodyHandler, jsonMav);
			assertThat(jsonMav.getModelMap()).isEmpty();
			verify(brandingService, never()).getOrDefaults(any());

			// 4. Redirect view must be skipped
			HandlerMethod htmlHandler = new HandlerMethod(new DummyHtmlController(),
					DummyHtmlController.class.getMethod("page"));
			ModelAndView redirectMav = new ModelAndView("redirect:/admin");
			advice.postHandle(request, response, htmlHandler, redirectMav);
			assertThat(redirectMav.getModelMap()).isEmpty();
			verify(brandingService, never()).getOrDefaults(any());

			// 5. Regular HTML @Controller receives localizer and realmBranding
			ModelAndView htmlMav = new ModelAndView("pages/login");
			advice.postHandle(request, response, htmlHandler, htmlMav);
			assertThat(htmlMav.getModelMap().get("localizer")).isSameAs(localizer);
			assertThat(htmlMav.getModelMap().get("realmBranding")).isSameAs(branding);
			verify(brandingService, times(1)).getOrDefaults(acme.id());

			// 6. WardenErrorController.handleHtmlError receives localizer and preserves pre-set realmBranding
			Method errorHtmlMethod = WardenErrorController.class.getMethod(
					"handleHtmlError",
					jakarta.servlet.http.HttpServletRequest.class,
					jakarta.servlet.http.HttpServletResponse.class,
					org.springframework.security.core.Authentication.class,
					org.springframework.ui.Model.class);
			HandlerMethod errorHtmlHandler = new HandlerMethod(mock(WardenErrorController.class), errorHtmlMethod);
			ModelAndView errorMav = new ModelAndView("pages/error");
			errorMav.addObject("realmBranding", branding);
			advice.postHandle(request, response, errorHtmlHandler, errorMav);
			assertThat(errorMav.getModelMap().get("localizer")).isSameAs(localizer);
			assertThat(errorMav.getModelMap().get("realmBranding")).isSameAs(branding);
			verify(brandingService, times(1)).getOrDefaults(acme.id());
			return null;
		});
	}

	@Test
	void jwtTokenCustomizerQueriesRolesAndGroupsOnlyOnceAcrossAccessAndIdTokenInSameRequest() {
		GroupService groupService = mock(GroupService.class);
		UUID realmId = UUID.randomUUID();
		UUID userId = UUID.randomUUID();
		when(groupService.findEffectiveRoleNamesByUser(realmId, userId)).thenReturn(List.of("admin", "viewer"));
		when(groupService.findGroupNamesByUser(realmId, userId)).thenReturn(List.of("platform"));

		AuthorizationServerConfiguration config = new AuthorizationServerConfiguration();
		OAuth2TokenCustomizer<JwtEncodingContext> customizer = invokeJwtTokenCustomizer(config, groupService);

		MockHttpServletRequest request = new MockHttpServletRequest();
		RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));

		WardenUserDetails details = new WardenUserDetails(realmId, userId, "alice", null, true, List.of("admin"));
		UsernamePasswordAuthenticationToken principal =
				UsernamePasswordAuthenticationToken.authenticated(details, null, details.getAuthorities());
		RegisteredClient registeredClient = RegisteredClient.withId(UUID.randomUUID().toString())
				.clientId("app")
				.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
				.redirectUri("https://app.example/cb")
				.clientSettings(ClientSettings.builder().build())
				.build();

		JwtClaimsSet.Builder accessClaims = JwtClaimsSet.builder();
		JwtEncodingContext accessCtx = mock(JwtEncodingContext.class);
		when(accessCtx.getTokenType()).thenReturn(OAuth2TokenType.ACCESS_TOKEN);
		when(accessCtx.getAuthorizationGrantType()).thenReturn(AuthorizationGrantType.AUTHORIZATION_CODE);
		when(accessCtx.getPrincipal()).thenReturn(principal);
		when(accessCtx.getAuthorizedScopes()).thenReturn(Set.of("openid", "groups"));
		when(accessCtx.getRegisteredClient()).thenReturn(registeredClient);
		when(accessCtx.getClaims()).thenReturn(accessClaims);

		JwtClaimsSet.Builder idClaims = JwtClaimsSet.builder();
		JwtEncodingContext idCtx = mock(JwtEncodingContext.class);
		when(idCtx.getTokenType()).thenReturn(new OAuth2TokenType(OidcParameterNames.ID_TOKEN));
		when(idCtx.getAuthorizationGrantType()).thenReturn(AuthorizationGrantType.AUTHORIZATION_CODE);
		when(idCtx.getPrincipal()).thenReturn(principal);
		when(idCtx.getAuthorizedScopes()).thenReturn(Set.of("openid", "groups"));
		when(idCtx.getRegisteredClient()).thenReturn(registeredClient);
		when(idCtx.getClaims()).thenReturn(idClaims);

		customizer.customize(accessCtx);
		customizer.customize(idCtx);

		assertThat(accessClaims.build().getClaimAsStringList("roles")).containsExactly("admin", "viewer");
		assertThat(accessClaims.build().getClaimAsStringList("groups")).containsExactly("platform");
		assertThat(idClaims.build().getClaimAsStringList("roles")).containsExactly("admin", "viewer");
		assertThat(idClaims.build().getClaimAsStringList("groups")).containsExactly("platform");

		verify(groupService, times(1)).findEffectiveRoleNamesByUser(realmId, userId);
		verify(groupService, times(1)).findGroupNamesByUser(realmId, userId);
	}

	@Test
	void wardenUserDetailsDeserializerPreservesBackwardCompatibilityAndRoundTripsNewFields() throws Exception {
		JsonMapper mapper = createOAuth2JsonMapper();
		UUID realmId = UUID.randomUUID();
		UUID userId = UUID.randomUUID();

		// Legacy JSON payload without mfaEnabled, failedLoginAttempts, lockedUntil
		String legacyJson = """
				{
				  "@class": "com.yigitucun.warden.security.domain.WardenUserDetails",
				  "realmId": "%s",
				  "userId": "%s",
				  "username": "alice",
				  "enabled": true,
				  "accountNonLocked": true,
				  "emailVerificationPending": false,
				  "authorities": [
				    "java.util.ArrayList",
				    [
				      {
				        "@class": "org.springframework.security.core.authority.SimpleGrantedAuthority",
				        "authority": "ROLE_USER"
				      }
				    ]
				  ]
				}
				""".formatted(realmId, userId);

		WardenUserDetails fromLegacy = mapper.readValue(legacyJson, WardenUserDetails.class);
		assertThat(fromLegacy.getRealmId()).isEqualTo(realmId);
		assertThat(fromLegacy.getUserId()).isEqualTo(userId);
		assertThat(fromLegacy.getUsername()).isEqualTo("alice");
		assertThat(fromLegacy.getMfaEnabled()).isNull();
		assertThat(fromLegacy.getFailedLoginAttempts()).isZero();
		assertThat(fromLegacy.getLockedUntil()).isNull();
		assertThat(fromLegacy.hasFailedLoginState()).isFalse();

		// Round-trip with new fields populated
		Instant lockTime = Instant.parse("2026-12-24T13:00:00Z");
		WardenUserDetails enriched = new WardenUserDetails(
				realmId, userId, "alice", "secret-hash", true, false, true,
				Boolean.TRUE, 4, lockTime, List.of("ADMIN")
		);
		String serialized = mapper.writeValueAsString(enriched);
		assertThat(serialized).doesNotContain("secret-hash");

		WardenUserDetails deserialized = mapper.readValue(serialized, WardenUserDetails.class);
		assertThat(deserialized.getMfaEnabled()).isTrue();
		assertThat(deserialized.getFailedLoginAttempts()).isEqualTo(4);
		assertThat(deserialized.getLockedUntil()).isEqualTo(lockTime);
		assertThat(deserialized.hasFailedLoginState()).isTrue();
		assertThat(deserialized.getPassword()).isNull();
	}

	@Test
	void brokerCallbackRateLimitsInvalidStateFloodWithoutBlockingValidNatCallbacks() throws Exception {
		IdentityProviderService idpService = mock(IdentityProviderService.class);
		FederatedIdentityService fedService = mock(FederatedIdentityService.class);
		ExternalOAuthClient oauthClient = mock(ExternalOAuthClient.class);
		LoginCompletionService loginCompletionService = mock(LoginCompletionService.class);
		AuditLogService auditLogService = mock(AuditLogService.class);

		WardenRateLimitProperties props = new WardenRateLimitProperties();
		props.getAuth().setCapacity(2);
		props.getAuth().setWindow(Duration.ofSeconds(60));
		CaffeineRateLimiter limiter = new CaffeineRateLimiter(props);

		BrokerLoginController controller = instantiateBrokerController(
				idpService, fedService, oauthClient, loginCompletionService, auditLogService, limiter, props);

		Realm acme = new Realm(UUID.randomUUID(), "acme", "Acme", true, FIXED_NOW, FIXED_NOW);
		IdentityProvider google = new IdentityProvider(
				UUID.randomUUID(), acme.id(), IdentityProviderType.GOOGLE,
				IdentityProviderPreset.GOOGLE.key(), IdentityProviderPreset.GOOGLE.protocol(),
				"google", "Google", true, "client-id", "enc",
				null, null, null, null, null, "openid email", null, null, null,
				true, FIXED_NOW, FIXED_NOW
		);
		when(idpService.findByAlias(acme.id(), "google")).thenReturn(Optional.of(google));

		String sharedCorpNatIp = "203.0.113.42";

		RealmContext.callWith(acme, () -> {
			// 2 invalid-state callbacks allowed (redirect to login?error)
			for (int i = 0; i < 2; i++) {
				MockHttpServletRequest req = new MockHttpServletRequest("GET", "/realms/acme/broker/google/callback");
				req.setRemoteAddr(sharedCorpNatIp);
				MockHttpServletResponse resp = new MockHttpServletResponse();
				controller.handleCallback("google", "bad-code", "bad-state", null, req, resp);
				assertThat(resp.getStatus()).isEqualTo(302);
			}

			// 3rd invalid-state callback from the same IP is throttled with 429
			MockHttpServletRequest floodReq = new MockHttpServletRequest("GET", "/realms/acme/broker/google/callback");
			floodReq.setRemoteAddr(sharedCorpNatIp);
			MockHttpServletResponse floodResp = new MockHttpServletResponse();
			controller.handleCallback("google", "bad-code", "bad-state", null, floodReq, floodResp);
			assertThat(floodResp.getStatus()).isEqualTo(429);
			assertThat(floodResp.getHeader("Retry-After")).isNotBlank();

			// A legitimate user behind the SAME corporate NAT IP with a valid session + state STILL succeeds!
			MockHttpServletRequest validReq = new MockHttpServletRequest("GET", "/realms/acme/broker/google/callback");
			validReq.setRemoteAddr(sharedCorpNatIp);
			validReq.getSession(true).setAttribute(
					BrokerAuthorizationRequest.SESSION_ATTRIBUTE,
					new BrokerAuthorizationRequest(
							acme.id(), google.id(), "google", "valid-state-xyz", "nonce-1", "verifier-1",
							"http://localhost/realms/acme/broker/google/callback", FIXED_NOW
					)
			);
			MockHttpServletResponse validResp = new MockHttpServletResponse();

			User alice = new User(UUID.randomUUID(), acme.id(), "alice", "alice@acme.test",
					"Alice", "Smith", true, true, FIXED_NOW, FIXED_NOW);
			ExternalUserProfile profile = new ExternalUserProfile("ext-1", "alice@acme.test", true, "Alice", "Smith", "alice");
			when(idpService.decryptClientSecret(google)).thenReturn("secret");
			when(oauthClient.exchangeCodeForProfile(eq(google), eq("secret"), eq("good-code"), any(), eq("nonce-1"), eq("verifier-1")))
					.thenReturn(profile);
			when(fedService.resolveOrProvisionUserWithOutcome(acme, google, profile))
					.thenReturn(new FederatedIdentityService.ResolutionResult(alice, false));
			when(loginCompletionService.completeUserLogin(
					eq(acme), eq(alice), anyBoolean(), anyBoolean(),
					eq(PendingMfaAuthentication.PrimaryAuthMethod.FEDERATED_IDP), eq(null),
					eq(validReq), eq(validResp)))
					.thenReturn(new LoginCompletionResult(LoginCompletionResult.Status.AUTHENTICATED, "/realms/acme/account", null, false));

			controller.handleCallback("google", "good-code", "valid-state-xyz", null, validReq, validResp);
			assertThat(validResp.getStatus()).isEqualTo(302);
			assertThat(validResp.getRedirectedUrl()).isEqualTo("/realms/acme/account");
			return null;
		});
	}

	@SuppressWarnings("unchecked")
	private static OAuth2TokenCustomizer<JwtEncodingContext> invokeJwtTokenCustomizer(
			AuthorizationServerConfiguration config,
			GroupService groupService
	) {
		try {
			Method method = AuthorizationServerConfiguration.class.getDeclaredMethod("jwtTokenCustomizer", GroupService.class);
			method.setAccessible(true);
			return (OAuth2TokenCustomizer<JwtEncodingContext>) method.invoke(config, groupService);
		}
		catch (Exception ex) {
			throw new RuntimeException(ex);
		}
	}

	private static JsonMapper createOAuth2JsonMapper() {
		ClassLoader classLoader = WardenOAuth2AuthorizationService.class.getClassLoader();
		BasicPolymorphicTypeValidator.Builder typeValidatorBuilder = BasicPolymorphicTypeValidator.builder()
				.allowIfSubType(WardenUserDetails.class);
		return JsonMapper.builder()
				.addModules(SecurityJacksonModules.getModules(classLoader, typeValidatorBuilder))
				.addMixIn(WardenUserDetails.class, WardenUserDetailsMixin.class)
				.build();
	}

	private static BrokerLoginController instantiateBrokerController(
			IdentityProviderService idpService,
			FederatedIdentityService fedService,
			ExternalOAuthClient oauthClient,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			CaffeineRateLimiter limiter,
			WardenRateLimitProperties props
	) throws Exception {
		var ctor = BrokerLoginController.class.getDeclaredConstructor(
				IdentityProviderService.class,
				FederatedIdentityService.class,
				ExternalOAuthClient.class,
				LoginCompletionService.class,
				AuditLogService.class,
				com.yigitucun.warden.ratelimit.application.RateLimiter.class,
				WardenRateLimitProperties.class,
				SecureRandom.class,
				Clock.class
		);
		ctor.setAccessible(true);
		return ctor.newInstance(
				idpService, fedService, oauthClient, loginCompletionService, auditLogService,
				limiter, props, new SecureRandom(), Clock.fixed(FIXED_NOW, ZoneOffset.UTC)
		);
	}

	@RestController
	static class DummyRestController {

		public String endpoint() {
			return "ok";
		}

	}

	@Controller
	static class DummyHtmlController {

		public String page() {
			return "pages/login";
		}

		@ResponseBody
		public String jsonBody() {
			return "{}";
		}

	}

}
