package com.yigitucun.warden.oauth2;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponents;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class OidcConformanceComplianceIntegrationTest extends AbstractIntegrationTest {

	private static final String USER_PASSWORD = "correct-horse-battery-staple";
	private static final String ACME_REDIRECT = "https://rp.acme.test/callback";
	private static final String ACME_REDIRECT_WITH_QUERY = "https://rp.acme.test/callback?tenant=acme";
	private static final String ACME_POST_LOGOUT = "https://rp.acme.test/logged-out";
	private static final String GLOBEX_REDIRECT = "https://rp.globex.test/callback";
	private static final String EVIL_REDIRECT = "https://evil.attacker.test/steal";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
	};

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private OAuth2AuthorizationConsentService authorizationConsentService;

	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;
	private OAuth2ClientWithSecret acmeWebClient;
	private OAuth2ClientWithSecret acmeConsentClient;
	private OAuth2ClientWithSecret acmeAdminApiClient;
	private OAuth2ClientWithSecret globexWebClient;

	@BeforeEach
	void setUp() {
		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		this.globexRealm = this.realmService.create("globex", "Globex Inc");

		this.alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		this.alice = this.userService.setEmailVerified(this.acmeRealm.id(), this.alice.id(), true);
		this.credentialService.setPassword(this.acmeRealm.id(), this.alice.id(), USER_PASSWORD);

		this.acmeWebClient = this.clientService.create(
				this.acmeRealm.id(),
				"acme-web",
				new OAuth2ClientSettings(
						"Acme Web",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(
								OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE,
								OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN
						),
						List.of(ACME_REDIRECT, ACME_REDIRECT_WITH_QUERY),
						List.of(ACME_POST_LOGOUT),
						List.of("openid", "profile", "email"),
						true,
						false,
						900,
						2_592_000
				)
		);

		this.acmeConsentClient = this.clientService.create(
				this.acmeRealm.id(),
				"acme-consent",
				new OAuth2ClientSettings(
						"Acme Consent App",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of(ACME_REDIRECT),
						List.of(),
						List.of("openid", "profile", "email"),
						true,
						true,
						900,
						2_592_000
				)
		);

		this.acmeAdminApiClient = this.clientService.create(
				this.acmeRealm.id(),
				"acme-admin-api",
				new OAuth2ClientSettings(
						"Acme Admin API M2M",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of(AdminApiScopes.READ, AdminApiScopes.WRITE),
						false,
						false,
						900,
						2_592_000
				)
		);

		this.globexWebClient = this.clientService.create(
				this.globexRealm.id(),
				"globex-web",
				new OAuth2ClientSettings(
						"Globex Web",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of(GLOBEX_REDIRECT),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						900,
						2_592_000
				)
		);
	}

	@AfterEach
	void tearDown() {
		this.jwkKeyRepository.deleteAll();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.clientService.findAllByRealm(realm.id())
						.forEach(client -> this.clientService.delete(realm.id(), client.id()));
				this.userService.findAllByRealm(realm.id()).forEach(user -> {
					this.credentialService.deleteAllForUser(realm.id(), user.id());
					this.userService.delete(realm.id(), user.id());
				});
				this.realmService.delete(realm.id());
			}
		}
	}

	@Test
	void promptNoneUnauthenticatedReturnsLoginRequiredRedirectAndGuardsOpenRedirect() throws Exception {
		String codeChallenge = createS256CodeChallenge("prompt-none-unauth-verifier-0123456789012345678901234");
		String state = "state-prompt-none-1";

		// Valid client + registered redirect_uri -> 302 redirect_uri?error=login_required&state=... (NOT /login)
		MvcResult result = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", ACME_REDIRECT_WITH_QUERY)
						.queryParam("scope", "openid profile")
						.queryParam("state", state)
						.queryParam("prompt", "none")
						.queryParam("code_challenge", codeChallenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		String location = result.getResponse().getRedirectedUrl();
		assertThat(location).isNotNull();
		assertThat(location).startsWith(ACME_REDIRECT_WITH_QUERY + "&");
		assertThat(location).doesNotContain("/login");
		UriComponents uri = UriComponentsBuilder.fromUriString(location).build();
		assertThat(uri.getQueryParams().getFirst("tenant")).isEqualTo("acme");
		assertThat(uri.getQueryParams().getFirst("error")).isEqualTo("login_required");
		assertThat(uri.getQueryParams().getFirst("state")).isEqualTo(state);

		// Unregistered redirect_uri -> 400 (NEVER redirect!)
		this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", EVIL_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("state", state)
						.queryParam("prompt", "none")
						.queryParam("code_challenge", codeChallenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("login_required"));
	}

	@Test
	void promptNoneWithCombinedPromptReturnsInvalidRequest() throws Exception {
		String codeChallenge = createS256CodeChallenge("prompt-none-combo-verifier-0123456789012345678901234");
		String state = "state-combo-1";

		MvcResult result = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", ACME_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("state", state)
						.queryParam("prompt", "none login")
						.queryParam("code_challenge", codeChallenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		UriComponents uri = UriComponentsBuilder.fromUriString(result.getResponse().getRedirectedUrl()).build();
		assertThat(uri.getHost()).isEqualTo("rp.acme.test");
		assertThat(uri.getQueryParams().getFirst("error")).isEqualTo("invalid_request");
		assertThat(uri.getQueryParams().getFirst("state")).isEqualTo(state);
	}

	@Test
	void promptNoneConsentRequiredWhenUnconsentedAndIssuesCodeWhenConsented() throws Exception {
		Cookie sessionCookie = loginToRealm("acme", "alice", USER_PASSWORD);
		String codeVerifier = "prompt-none-consent-verifier-0123456789012345678901234";
		String codeChallenge = createS256CodeChallenge(codeVerifier);
		String state = "state-consent-1";

		// Authenticated, requireConsent=true, no consent yet -> error=consent_required
		MvcResult unconsented = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(sessionCookie)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-consent")
						.queryParam("redirect_uri", ACME_REDIRECT)
						.queryParam("scope", "openid profile")
						.queryParam("state", state)
						.queryParam("prompt", "none")
						.queryParam("code_challenge", codeChallenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		UriComponents errorUri = UriComponentsBuilder.fromUriString(unconsented.getResponse().getRedirectedUrl()).build();
		assertThat(errorUri.getHost()).isEqualTo("rp.acme.test");
		assertThat(errorUri.getQueryParams().getFirst("error")).isEqualTo("consent_required");
		assertThat(errorUri.getQueryParams().getFirst("state")).isEqualTo(state);

		// Grant consent for openid + profile scope (matching Spring Authorization Server's consent storage)
		RealmContext.callWith(this.acmeRealm, () -> {
			this.authorizationConsentService.save(OAuth2AuthorizationConsent
					.withId(this.acmeConsentClient.client().id().toString(), "alice")
					.authority(new SimpleGrantedAuthority("SCOPE_openid"))
					.authority(new SimpleGrantedAuthority("SCOPE_profile"))
					.build());
			return null;
		});

		// Now prompt=none issues authorization code normally
		MvcResult consented = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(sessionCookie)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-consent")
						.queryParam("redirect_uri", ACME_REDIRECT)
						.queryParam("scope", "openid profile")
						.queryParam("state", "state-consent-2")
						.queryParam("prompt", "none")
						.queryParam("code_challenge", codeChallenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		String consentedRedirect = consented.getResponse().getRedirectedUrl();
		UriComponents successUri = UriComponentsBuilder.fromUriString(consentedRedirect).build();
		assertThat(successUri.getHost()).isEqualTo("rp.acme.test");
		assertThat(successUri.getQueryParams().getFirst("code"))
				.as("Expected authorization code in redirect: %s", consentedRedirect)
				.isNotBlank();
		assertThat(successUri.getQueryParams().getFirst("state")).isEqualTo("state-consent-2");
	}

	@Test
	void rpInitiatedLogoutWithoutPostLogoutRedirectUriRedirectsToActiveRealmLogin() throws Exception {
		Cookie sessionCookie = loginToRealm("acme", "alice", USER_PASSWORD);
		TokenPair tokens = authorizeAndExchange(sessionCookie, "acme", "acme-web", this.acmeWebClient.rawClientSecret(),
				ACME_REDIRECT, "openid profile", Map.of());

		// Without post_logout_redirect_uri -> /realms/acme/login?logout (NEVER /realms/master/login or /)
		MvcResult logoutWithoutRedirect = this.mockMvc.perform(get("/realms/acme/connect/logout")
						.cookie(sessionCookie)
						.queryParam("id_token_hint", tokens.idToken()))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		assertThat(logoutWithoutRedirect.getResponse().getRedirectedUrl())
				.isEqualTo("/realms/acme/login?logout");

		// Explicit valid post_logout_redirect_uri + state continues to work identically
		Cookie sessionCookie2 = loginToRealm("acme", "alice", USER_PASSWORD);
		TokenPair tokens2 = authorizeAndExchange(sessionCookie2, "acme", "acme-web", this.acmeWebClient.rawClientSecret(),
				ACME_REDIRECT, "openid profile", Map.of());

		MvcResult logoutWithRedirect = this.mockMvc.perform(get("/realms/acme/connect/logout")
						.cookie(sessionCookie2)
						.queryParam("id_token_hint", tokens2.idToken())
						.queryParam("post_logout_redirect_uri", ACME_POST_LOGOUT)
						.queryParam("state", "logout-state-42"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		assertThat(logoutWithRedirect.getResponse().getRedirectedUrl())
				.isEqualTo(ACME_POST_LOGOUT + "?state=logout-state-42");
	}

	@Test
	void promptLoginForcesReauthenticationWithoutLoopAndProducesStrictlyLaterAuthTime() throws Exception {
		Cookie sessionCookie = loginToRealm("acme", "alice", USER_PASSWORD);
		TokenPair firstTokens = authorizeAndExchange(sessionCookie, "acme", "acme-web",
				this.acmeWebClient.rawClientSecret(), ACME_REDIRECT, "openid profile", Map.of());

		long firstAuthTime = extractAuthTimeClaim(firstTokens.idToken());
		assertThat(firstAuthTime).isGreaterThan(0L);

		// Ensure wall clock advances to a strictly later epoch second before re-authentication
		Thread.sleep(1_100L);

		String verifier2 = "prompt-login-verifier-2-012345678901234567890123456789";
		String challenge2 = createS256CodeChallenge(verifier2);

		// 1. prompt=login on already-authenticated session redirects to /realms/acme/login
		MvcResult reauthRedirect = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(sessionCookie)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", ACME_REDIRECT)
						.queryParam("scope", "openid profile")
						.queryParam("state", "reauth-state-1")
						.queryParam("prompt", "login")
						.queryParam("code_challenge", challenge2)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		assertThat(reauthRedirect.getResponse().getRedirectedUrl()).isEqualTo("/realms/acme/login");
		Cookie preReauthCookie = latestSessionCookie(reauthRedirect, sessionCookie);

		// 2. User re-authenticates; login redirects back to saved authorize URL
		MvcResult loginResult = this.mockMvc.perform(post("/realms/acme/login")
						.cookie(preReauthCookie)
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		String savedAuthorizeUrl = loginResult.getResponse().getRedirectedUrl();
		assertThat(savedAuthorizeUrl).startsWith("/realms/acme/oauth2/authorize?");
		assertThat(savedAuthorizeUrl).contains("prompt=login");
		Cookie postReauthCookie = latestSessionCookie(loginResult, preReauthCookie);

		// 3. Following saved authorize URL issues authorization code (NO infinite loop back to /login!)
		MvcResult codeResult = this.mockMvc.perform(get(URI.create("http://localhost" + savedAuthorizeUrl))
						.cookie(postReauthCookie))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		String callbackUrl = codeResult.getResponse().getRedirectedUrl();
		assertThat(callbackUrl).startsWith(ACME_REDIRECT + "?");
		String code = UriComponentsBuilder.fromUriString(callbackUrl).build().getQueryParams().getFirst("code");
		assertThat(code).isNotBlank();

		TokenPair secondTokens = exchangeCode("acme", "acme-web", this.acmeWebClient.rawClientSecret(),
				ACME_REDIRECT, code, verifier2);
		long secondAuthTime = extractAuthTimeClaim(secondTokens.idToken());
		assertThat(secondAuthTime).isGreaterThan(firstAuthTime);
	}

	@Test
	void maxAgeZeroAndExpiredMaxAgeForceReauthAndInvalidMaxAgeReturnsInvalidRequest() throws Exception {
		Cookie sessionCookie = loginToRealm("acme", "alice", USER_PASSWORD);
		TokenPair initialTokens = authorizeAndExchange(sessionCookie, "acme", "acme-web",
				this.acmeWebClient.rawClientSecret(), ACME_REDIRECT, "openid", Map.of());
		long initialAuthTime = extractAuthTimeClaim(initialTokens.idToken());

		// Invalid max_age=abc -> 302 redirect_uri?error=invalid_request&state=...
		String challenge = createS256CodeChallenge("max-age-verifier-012345678901234567890123456789012");
		MvcResult invalidMaxAge = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(sessionCookie)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", ACME_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("state", "max-age-bad")
						.queryParam("max_age", "abc")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		UriComponents badUri = UriComponentsBuilder.fromUriString(invalidMaxAge.getResponse().getRedirectedUrl()).build();
		assertThat(badUri.getHost()).isEqualTo("rp.acme.test");
		assertThat(badUri.getQueryParams().getFirst("error")).isEqualTo("invalid_request");
		assertThat(badUri.getQueryParams().getFirst("state")).isEqualTo("max-age-bad");

		// Negative max_age=-1 -> invalid_request
		MvcResult negativeMaxAge = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(sessionCookie)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", ACME_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("state", "max-age-neg")
						.queryParam("max_age", "-1")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(UriComponentsBuilder.fromUriString(negativeMaxAge.getResponse().getRedirectedUrl())
				.build().getQueryParams().getFirst("error")).isEqualTo("invalid_request");

		// Wait >1s so max_age=1 is exceeded and new auth_time is strictly later
		Thread.sleep(1_150L);

		// max_age=1 forces re-authentication and emits fresh auth_time
		String verifierMaxAge1 = "max-age-1-verifier-01234567890123456789012345678901";
		MvcResult maxAge1Redirect = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(sessionCookie)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", ACME_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("state", "max-age-1")
						.queryParam("max_age", "1")
						.queryParam("code_challenge", createS256CodeChallenge(verifierMaxAge1))
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(maxAge1Redirect.getResponse().getRedirectedUrl()).isEqualTo("/realms/acme/login");

		Cookie afterMaxAge1Login = completeReauthAndVerifyFreshAuthTime(
				latestSessionCookie(maxAge1Redirect, sessionCookie),
				verifierMaxAge1,
				initialAuthTime
		);

		// max_age=0 immediately forces re-authentication even on brand-new session
		Thread.sleep(1_100L);
		String verifierMaxAge0 = "max-age-0-verifier-01234567890123456789012345678901";
		MvcResult maxAge0Redirect = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(afterMaxAge1Login)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", ACME_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("state", "max-age-0")
						.queryParam("max_age", "0")
						.queryParam("code_challenge", createS256CodeChallenge(verifierMaxAge0))
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(maxAge0Redirect.getResponse().getRedirectedUrl()).isEqualTo("/realms/acme/login");

		completeReauthAndVerifyFreshAuthTime(
				latestSessionCookie(maxAge0Redirect, afterMaxAge1Login),
				verifierMaxAge0,
				initialAuthTime + 1
		);
	}

	@Test
	void requestAndRequestUriParametersAreExplicitlyRejectedAndPublishedInDiscovery() throws Exception {
		// Discovery publishes request_parameter_supported=false and request_uri_parameter_supported=false
		this.mockMvc.perform(get("/realms/acme/.well-known/openid-configuration"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.request_parameter_supported").value(false))
				.andExpect(jsonPath("$.request_uri_parameter_supported").value(false));

		Cookie sessionCookie = loginToRealm("acme", "alice", USER_PASSWORD);
		String challenge = createS256CodeChallenge("request-param-verifier-012345678901234567890123456");

		// request=<jwt> with valid client + redirect_uri -> 302 error=request_not_supported
		MvcResult requestParamRes = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(sessionCookie)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", ACME_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("state", "req-state-1")
						.queryParam("request", "eyJhbGciOiJub25lIn0.eyJjbGllbnRfaWQiOiJhY21lLXdlYiJ9.")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		UriComponents reqUri = UriComponentsBuilder.fromUriString(requestParamRes.getResponse().getRedirectedUrl()).build();
		assertThat(reqUri.getHost()).isEqualTo("rp.acme.test");
		assertThat(reqUri.getQueryParams().getFirst("error")).isEqualTo("request_not_supported");
		assertThat(reqUri.getQueryParams().getFirst("state")).isEqualTo("req-state-1");
		assertThat(reqUri.getQueryParams().getFirst("code")).isNull();

		// request_uri=https://... with valid client + redirect_uri -> 302 error=request_uri_not_supported
		MvcResult requestUriParamRes = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(sessionCookie)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", ACME_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("state", "req-uri-state-1")
						.queryParam("request_uri", "https://rp.acme.test/request.jwt")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		UriComponents reqUriParamUri = UriComponentsBuilder.fromUriString(
				requestUriParamRes.getResponse().getRedirectedUrl()).build();
		assertThat(reqUriParamUri.getHost()).isEqualTo("rp.acme.test");
		assertThat(reqUriParamUri.getQueryParams().getFirst("error")).isEqualTo("request_uri_not_supported");
		assertThat(reqUriParamUri.getQueryParams().getFirst("state")).isEqualTo("req-uri-state-1");

		// Unregistered redirect_uri -> 400 (no open redirect!)
		this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(sessionCookie)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", EVIL_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("request", "eyJhbGciOiJub25lIn0.e30."))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("request_not_supported"));

		this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(sessionCookie)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", EVIL_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("request_uri", "https://rp.acme.test/request.jwt"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("request_uri_not_supported"));
	}

	@Test
	void missingResponseTypeRedirectsWithInvalidRequestOnlyForRegisteredRedirectUri() throws Exception {
		Cookie sessionCookie = loginToRealm("acme", "alice", USER_PASSWORD);

		// Valid client + registered redirect_uri -> 302 redirect_uri?error=invalid_request&state=...
		MvcResult validRes = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(sessionCookie)
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", ACME_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("state", "missing-rt-state"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		UriComponents uri = UriComponentsBuilder.fromUriString(validRes.getResponse().getRedirectedUrl()).build();
		assertThat(uri.getHost()).isEqualTo("rp.acme.test");
		assertThat(uri.getQueryParams().getFirst("error")).isEqualTo("invalid_request");
		assertThat(uri.getQueryParams().getFirst("state")).isEqualTo("missing-rt-state");

		// Unregistered redirect_uri -> 400 (no open redirect)
		this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(sessionCookie)
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", EVIL_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("state", "missing-rt-state"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_request"));
	}

	@Test
	void userInfoAcceptsPostFormEncodedAccessTokenWhileRejectingQueryStringAndAdminApiFormBody() throws Exception {
		Cookie sessionCookie = loginToRealm("acme", "alice", USER_PASSWORD);
		TokenPair tokens = authorizeAndExchange(sessionCookie, "acme", "acme-web",
				this.acmeWebClient.rawClientSecret(), ACME_REDIRECT, "openid profile email", Map.of());

		// POST /realms/acme/userinfo with form-encoded access_token -> 200 OK with user claims
		this.mockMvc.perform(post("/realms/acme/userinfo")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("access_token", tokens.accessToken()))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.sub").value(this.alice.id().toString()))
				.andExpect(jsonPath("$.email").value("alice@acme.test"))
				.andExpect(jsonPath("$.preferred_username").value("alice"));

		// Query-string ?access_token= MUST remain rejected (GET and POST)
		this.mockMvc.perform(get("/realms/acme/userinfo")
						.queryParam("access_token", tokens.accessToken()))
				.andExpect(status().isUnauthorized());

		this.mockMvc.perform(post("/realms/acme/userinfo")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.queryParam("access_token", tokens.accessToken()))
				.andExpect(status().isUnauthorized());

		// Admin REST API MUST still reject form-encoded body bearer tokens
		MvcResult m2mRes = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("acme-admin-api", this.acmeAdminApiClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ + " " + AdminApiScopes.WRITE))
				.andExpect(status().isOk())
				.andReturn();
		String adminAccessToken = (String) JSON_MAPPER.readValue(
				m2mRes.getResponse().getContentAsString(), MAP_TYPE).get("access_token");

		this.mockMvc.perform(post("/api/v1/realms/acme/users")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("access_token", adminAccessToken))
				.andExpect(status().isUnauthorized());
	}

	@Test
	void crossRealmClientNeverRedirectsAndCrossRealmSessionReturnsLoginRequiredOnPromptNone() throws Exception {
		String challenge = createS256CodeChallenge("cross-realm-verifier-0123456789012345678901234567");

		// acme-web client_id on globex authorize endpoint -> NEVER redirects (400)
		this.mockMvc.perform(get("/realms/globex/oauth2/authorize")
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", ACME_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("prompt", "none")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("login_required"));

		this.mockMvc.perform(get("/realms/globex/oauth2/authorize")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", ACME_REDIRECT)
						.queryParam("scope", "openid"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_request"));

		// User authenticated in acme hitting globex with prompt=none & valid globex client -> error=login_required (not /login!)
		Cookie acmeSession = loginToRealm("acme", "alice", USER_PASSWORD);
		MvcResult crossRealmPromptNone = this.mockMvc.perform(get("/realms/globex/oauth2/authorize")
						.cookie(acmeSession)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "globex-web")
						.queryParam("redirect_uri", GLOBEX_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("state", "cross-realm-state")
						.queryParam("prompt", "none")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		UriComponents uri = UriComponentsBuilder.fromUriString(
				crossRealmPromptNone.getResponse().getRedirectedUrl()).build();
		assertThat(uri.getHost()).isEqualTo("rp.globex.test");
		assertThat(uri.getQueryParams().getFirst("error")).isEqualTo("login_required");
		assertThat(uri.getQueryParams().getFirst("state")).isEqualTo("cross-realm-state");
	}

	private Cookie completeReauthAndVerifyFreshAuthTime(
			Cookie preLoginCookie,
			String codeVerifier,
			long previousAuthTime
	) throws Exception {
		MvcResult loginResult = this.mockMvc.perform(post("/realms/acme/login")
						.cookie(preLoginCookie)
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		String savedAuthorizeUrl = loginResult.getResponse().getRedirectedUrl();
		assertThat(savedAuthorizeUrl).startsWith("/realms/acme/oauth2/authorize?");
		Cookie postLoginCookie = latestSessionCookie(loginResult, preLoginCookie);

		MvcResult codeResult = this.mockMvc.perform(get(URI.create("http://localhost" + savedAuthorizeUrl))
						.cookie(postLoginCookie))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		String callbackUrl = codeResult.getResponse().getRedirectedUrl();
		assertThat(callbackUrl).startsWith(ACME_REDIRECT + "?");
		String code = UriComponentsBuilder.fromUriString(callbackUrl).build().getQueryParams().getFirst("code");
		assertThat(code).isNotBlank();

		TokenPair tokens = exchangeCode("acme", "acme-web", this.acmeWebClient.rawClientSecret(),
				ACME_REDIRECT, code, codeVerifier);
		long newAuthTime = extractAuthTimeClaim(tokens.idToken());
		assertThat(newAuthTime).isGreaterThan(previousAuthTime);
		return postLoginCookie;
	}

	private Cookie loginToRealm(String realm, String username, String password) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/" + realm + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

	private TokenPair authorizeAndExchange(
			Cookie sessionCookie,
			String realm,
			String clientId,
			String clientSecret,
			String redirectUri,
			String scope,
			Map<String, String> extraParams
	) throws Exception {
		String verifier = "warden-pkce-verifier-" + Instant.now().toEpochMilli() + "-0123456789abcdef";
		String challenge = createS256CodeChallenge(verifier);
		var req = get("/realms/" + realm + "/oauth2/authorize")
				.cookie(sessionCookie)
				.queryParam("response_type", "code")
				.queryParam("client_id", clientId)
				.queryParam("redirect_uri", redirectUri)
				.queryParam("scope", scope)
				.queryParam("state", "st-" + Instant.now().toEpochMilli())
				.queryParam("code_challenge", challenge)
				.queryParam("code_challenge_method", "S256");
		for (Map.Entry<String, String> entry : extraParams.entrySet()) {
			req.queryParam(entry.getKey(), entry.getValue());
		}
		MvcResult authResult = this.mockMvc.perform(req)
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String location = authResult.getResponse().getRedirectedUrl();
		assertThat(location).startsWith(redirectUri);
		String code = UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("code");
		assertThat(code).isNotBlank();
		return exchangeCode(realm, clientId, clientSecret, redirectUri, code, verifier);
	}

	private TokenPair exchangeCode(
			String realm,
			String clientId,
			String clientSecret,
			String redirectUri,
			String code,
			String codeVerifier
	) throws Exception {
		MvcResult tokenResult = this.mockMvc.perform(post("/realms/" + realm + "/oauth2/token")
						.with(httpBasic(clientId, clientSecret))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("code", code)
						.param("redirect_uri", redirectUri)
						.param("code_verifier", codeVerifier))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> body = JSON_MAPPER.readValue(tokenResult.getResponse().getContentAsString(), MAP_TYPE);
		return new TokenPair((String) body.get("access_token"), (String) body.get("id_token"));
	}

	private static long extractAuthTimeClaim(String idToken) throws Exception {
		JWTClaimsSet claims = SignedJWT.parse(idToken).getJWTClaimsSet();
		Object raw = claims.getClaim("auth_time");
		assertThat(raw).as("ID token must include auth_time claim").isNotNull();
		if (raw instanceof Number num) {
			return num.longValue();
		}
		if (raw instanceof java.util.Date date) {
			return date.toInstant().getEpochSecond();
		}
		throw new AssertionError("Unexpected auth_time claim type: " + raw.getClass());
	}

	private static Cookie latestSessionCookie(MvcResult result, Cookie fallback) {
		Cookie updated = result.getResponse().getCookie("SESSION");
		return updated != null ? updated : fallback;
	}

	private static String createS256CodeChallenge(String codeVerifier) throws Exception {
		MessageDigest digest = MessageDigest.getInstance("SHA-256");
		byte[] hash = digest.digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
		return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
	}

	private record TokenPair(String accessToken, String idToken) {
	}

}
