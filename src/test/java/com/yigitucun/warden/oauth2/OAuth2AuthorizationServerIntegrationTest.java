package com.yigitucun.warden.oauth2;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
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
import org.springframework.http.HttpHeaders;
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
class OAuth2AuthorizationServerIntegrationTest extends AbstractIntegrationTest {

	private static final String USER_PASSWORD = "correct-horse-battery-staple";
	private static final String REDIRECT_URI = "https://app.acme.test/callback";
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
	private OAuth2ClientWithSecret acmeServiceClient;
	private OAuth2ClientWithSecret acmeWebClient;
	private OAuth2ClientWithSecret globexWebClient;

	@BeforeEach
	void setUp() {
		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");

		alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		credentialService.setPassword(acmeRealm.id(), alice.id(), USER_PASSWORD);

		acmeServiceClient = clientService.create(
				acmeRealm.id(),
				"acme-service",
				new OAuth2ClientSettings(
						"Acme Service Client",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of("api.read", "api.write"),
						false,
						false,
						900,
						2_592_000
				)
		);

		acmeWebClient = clientService.create(
				acmeRealm.id(),
				"acme-web",
				new OAuth2ClientSettings(
						"Acme Web App",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(
								OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE,
								OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN
						),
						List.of(REDIRECT_URI),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						900,
						2_592_000
				)
		);

		globexWebClient = clientService.create(
				globexRealm.id(),
				"globex-web",
				new OAuth2ClientSettings(
						"Globex Web App",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(
								OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE,
								OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS
						),
						List.of("https://app.globex.test/callback"),
						List.of(),
						List.of("openid", "api.read"),
						true,
						false,
						900,
						2_592_000
				)
		);
	}

	@AfterEach
	void tearDown() {
		jwkKeyRepository.deleteAll();
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				clientService.findAllByRealm(realm.id())
						.forEach(client -> clientService.delete(realm.id(), client.id()));
				userService.findAllByRealm(realm.id()).forEach(user -> {
					credentialService.deleteAllForUser(realm.id(), user.id());
					userService.delete(realm.id(), user.id());
				});
				realmService.delete(realm.id());
			}
		}
	}

	@Test
	void oidcDiscoveryAndJwksAreExposedPerRealm() throws Exception {
		mockMvc.perform(get("/realms/acme/.well-known/openid-configuration"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.issuer").value("http://localhost/realms/acme"))
				.andExpect(jsonPath("$.authorization_endpoint").value("http://localhost/realms/acme/oauth2/authorize"))
				.andExpect(jsonPath("$.token_endpoint").value("http://localhost/realms/acme/oauth2/token"))
				.andExpect(jsonPath("$.jwks_uri").value("http://localhost/realms/acme/oauth2/jwks"))
				.andExpect(jsonPath("$.userinfo_endpoint").value("http://localhost/realms/acme/userinfo"));

		MvcResult jwksResult = mockMvc.perform(get("/realms/acme/oauth2/jwks"))
				.andExpect(status().isOk())
				.andReturn();

		String jwksBody = jwksResult.getResponse().getContentAsString();
		assertThat(jwksBody).doesNotContain("\"d\"");

		JWKSet acmeJwkSet = JWKSet.parse(jwksBody);
		assertThat(acmeJwkSet.getKeys()).hasSize(1);
		assertThat(acmeJwkSet.getKeys().getFirst().isPrivate()).isFalse();

		mockMvc.perform(get("/realms/unknown/.well-known/openid-configuration"))
				.andExpect(status().isNotFound());
	}

	@Test
	void clientCredentialsIssuesJwtVerifiedByRealmPublicJwks() throws Exception {
		MvcResult tokenResult = mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("acme-service", acmeServiceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", "api.read"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.token_type").value("Bearer"))
				.andExpect(jsonPath("$.scope").value("api.read"))
				.andReturn();

		Map<String, Object> tokenResponse = parseJson(tokenResult.getResponse().getContentAsString());
		String accessToken = (String) tokenResponse.get("access_token");
		assertThat(accessToken).isNotBlank();

		SignedJWT signedJwt = SignedJWT.parse(accessToken);
		assertThat(signedJwt.getJWTClaimsSet().getIssuer()).isEqualTo("http://localhost/realms/acme");
		assertThat(signedJwt.getJWTClaimsSet().getSubject()).isEqualTo("acme-service");
		assertThat(signedJwt.getJWTClaimsSet().getStringListClaim("scope")).containsExactly("api.read");

		JWKSet acmeJwkSet = fetchJwks("acme");
		RSAKey publicKey = (RSAKey) acmeJwkSet.getKeyByKeyId(signedJwt.getHeader().getKeyID());
		assertThat(publicKey).isNotNull();
		assertThat(signedJwt.verify(new RSASSAVerifier(publicKey))).isTrue();
	}

	@Test
	void authorizationCodeWithPkceAndRefreshTokenFlowIssuesVerifiedTokens() throws Exception {
		String codeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-warden-pkce-verifier";
		String codeChallenge = createS256CodeChallenge(codeVerifier);
		String state = "xyz-state-123";

		// 1. Unauthenticated authorize request redirects to realm login page
		MvcResult unauthAuthorize = mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid profile")
						.queryParam("state", state)
						.queryParam("code_challenge", codeChallenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		assertThat(unauthAuthorize.getResponse().getRedirectedUrl()).isEqualTo("/realms/acme/login");
		Cookie preLoginSession = unauthAuthorize.getResponse().getCookie("SESSION");
		assertThat(preLoginSession).isNotNull();

		// 2. User logs in to realm; Spring Security redirects back to saved authorize URL
		MvcResult loginResult = mockMvc.perform(post("/realms/acme/login")
						.cookie(preLoginSession)
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		Cookie authenticatedSession = loginResult.getResponse().getCookie("SESSION");
		assertThat(authenticatedSession).isNotNull();
		String savedAuthorizeUrl = loginResult.getResponse().getRedirectedUrl();
		assertThat(savedAuthorizeUrl).contains("/realms/acme/oauth2/authorize");

		// 3. Follow redirect to authorize endpoint with authenticated session
		MvcResult authorizeResult = mockMvc.perform(get(URI.create(savedAuthorizeUrl))
						.cookie(authenticatedSession)
						.accept(MediaType.TEXT_HTML))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		String callbackLocation = authorizeResult.getResponse().getRedirectedUrl();
		assertThat(callbackLocation).startsWith(REDIRECT_URI);

		UriComponents callbackUri = UriComponentsBuilder.fromUriString(callbackLocation).build();
		String code = callbackUri.getQueryParams().getFirst("code");
		String returnedState = callbackUri.getQueryParams().getFirst("state");
		assertThat(code).isNotBlank();
		assertThat(returnedState).isEqualTo(state);

		// 4. Exchange authorization code + PKCE verifier for access token, ID token, and refresh token
		MvcResult tokenResult = mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("acme-web", acmeWebClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("code", code)
						.param("redirect_uri", REDIRECT_URI)
						.param("code_verifier", codeVerifier))
				.andExpect(status().isOk())
				.andReturn();

		Map<String, Object> tokenResponse = parseJson(tokenResult.getResponse().getContentAsString());
		String accessToken = (String) tokenResponse.get("access_token");
		String idToken = (String) tokenResponse.get("id_token");
		String refreshToken = (String) tokenResponse.get("refresh_token");
		assertThat(accessToken).isNotBlank();
		assertThat(idToken).isNotBlank();
		assertThat(refreshToken).isNotBlank();

		JWKSet acmeJwkSet = fetchJwks("acme");

		SignedJWT accessJwt = SignedJWT.parse(accessToken);
		RSAKey accessPublicKey = (RSAKey) acmeJwkSet.getKeyByKeyId(accessJwt.getHeader().getKeyID());
		assertThat(accessPublicKey).isNotNull();
		assertThat(accessJwt.verify(new RSASSAVerifier(accessPublicKey))).isTrue();
		assertThat(accessJwt.getJWTClaimsSet().getIssuer()).isEqualTo("http://localhost/realms/acme");
		assertThat(accessJwt.getJWTClaimsSet().getSubject()).isEqualTo(alice.id().toString());

		SignedJWT idJwt = SignedJWT.parse(idToken);
		RSAKey idPublicKey = (RSAKey) acmeJwkSet.getKeyByKeyId(idJwt.getHeader().getKeyID());
		assertThat(idPublicKey).isNotNull();
		assertThat(idJwt.verify(new RSASSAVerifier(idPublicKey))).isTrue();
		assertThat(idJwt.getJWTClaimsSet().getIssuer()).isEqualTo("http://localhost/realms/acme");
		assertThat(idJwt.getJWTClaimsSet().getSubject()).isEqualTo(alice.id().toString());
		assertThat(idJwt.getJWTClaimsSet().getAudience()).contains("acme-web");

		// 5. Refresh token rotation
		MvcResult refreshResult = mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("acme-web", acmeWebClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "refresh_token")
						.param("refresh_token", refreshToken))
				.andExpect(status().isOk())
				.andReturn();

		Map<String, Object> refreshResponse = parseJson(refreshResult.getResponse().getContentAsString());
		assertThat(refreshResponse.get("access_token")).isNotNull().isNotEqualTo(accessToken);
		assertThat(refreshResponse.get("refresh_token")).isNotNull().isNotEqualTo(refreshToken);
	}

	@Test
	void crossRealmClientTokenAndConsentAreStrictlyIsolated() throws Exception {
		// 1. Realm A client cannot authenticate against Realm B token endpoint
		mockMvc.perform(post("/realms/globex/oauth2/token")
						.with(httpBasic("acme-service", acmeServiceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized());

		// 2. Token issued in Realm A cannot be verified with Realm B's JWKS or used on Realm B's UserInfo
		MvcResult acmeTokenResult = mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("acme-service", acmeServiceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", "api.read"))
				.andExpect(status().isOk())
				.andReturn();
		String acmeAccessToken = (String) parseJson(acmeTokenResult.getResponse().getContentAsString()).get("access_token");
		SignedJWT acmeJwt = SignedJWT.parse(acmeAccessToken);

		JWKSet globexJwkSet = fetchJwks("globex");
		assertThat(globexJwkSet.getKeyByKeyId(acmeJwt.getHeader().getKeyID())).isNull();
		RSAKey globexPublicKey = (RSAKey) globexJwkSet.getKeys().getFirst();
		assertThat(acmeJwt.verify(new RSASSAVerifier(globexPublicKey))).isFalse();

		mockMvc.perform(get("/realms/globex/userinfo")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeAccessToken))
				.andExpect(status().isUnauthorized());

		// 3. Realm A authorization code cannot be redeemed in Realm B
		String codeVerifier = "cross-realm-pkce-verifier-value-0123456789abcdef";
		String codeChallenge = createS256CodeChallenge(codeVerifier);

		MvcResult loginResult = mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie acmeSession = loginResult.getResponse().getCookie("SESSION");

		MvcResult authzResult = mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(acmeSession)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid")
						.queryParam("code_challenge", codeChallenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String acmeCode = UriComponentsBuilder.fromUriString(authzResult.getResponse().getRedirectedUrl())
				.build()
				.getQueryParams()
				.getFirst("code");
		assertThat(acmeCode).isNotBlank();

		mockMvc.perform(post("/realms/globex/oauth2/token")
						.with(httpBasic("globex-web", globexWebClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("code", acmeCode)
						.param("redirect_uri", "https://app.globex.test/callback")
						.param("code_verifier", codeVerifier))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_grant"));

		// 4. Consent service is strictly realm-scoped
		String acmeClientId = acmeWebClient.client().id().toString();
		OAuth2AuthorizationConsent consent = OAuth2AuthorizationConsent.withId(acmeClientId, "alice")
				.authority(new SimpleGrantedAuthority("SCOPE_openid"))
				.build();

		RealmContext.callWith(acmeRealm, () -> {
			authorizationConsentService.save(consent);
			OAuth2AuthorizationConsent loaded = authorizationConsentService.findById(acmeClientId, "alice");
			assertThat(loaded).isNotNull();
			assertThat(loaded.getScopes()).containsExactly("openid");
			return null;
		});

		RealmContext.callWith(globexRealm, () -> {
			assertThat(authorizationConsentService.findById(acmeClientId, "alice")).isNull();
			return null;
		});

		RealmContext.callWith(acmeRealm, () -> {
			authorizationConsentService.remove(consent);
			assertThat(authorizationConsentService.findById(acmeClientId, "alice")).isNull();
			return null;
		});
	}

	private JWKSet fetchJwks(String realmName) throws Exception {
		MvcResult result = mockMvc.perform(get("/realms/{realm}/oauth2/jwks", realmName))
				.andExpect(status().isOk())
				.andReturn();
		return JWKSet.parse(result.getResponse().getContentAsString());
	}

	private static Map<String, Object> parseJson(String body) {
		return JSON_MAPPER.readValue(body, MAP_TYPE);
	}

	private static String createS256CodeChallenge(String codeVerifier) throws Exception {
		byte[] digest = MessageDigest.getInstance("SHA-256")
				.digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
		return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
	}

}
