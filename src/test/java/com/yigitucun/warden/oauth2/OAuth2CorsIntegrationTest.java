package com.yigitucun.warden.oauth2;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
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
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class OAuth2CorsIntegrationTest extends AbstractIntegrationTest {

	private static final String PASSWORD = "correct-horse-battery-staple";
	private static final String SPA_ORIGIN = "https://app.example.com";
	private static final String GLOBEX_ORIGIN = "https://globex-spa.example.com";
	private static final String UNREGISTERED_ORIGIN = "https://evil.example.com";
	private static final String SPA_REDIRECT = SPA_ORIGIN + "/callback";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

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
	private JdbcClient jdbcClient;

	private Realm acmeRealm;
	private Realm globexRealm;
	private Realm emptyOriginsRealm;

	@BeforeEach
	void setUp() {
		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		this.globexRealm = this.realmService.create("globex", "Globex Inc");
		this.emptyOriginsRealm = this.realmService.create("public-meta", "Public Metadata");

		User alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		this.credentialService.setPassword(this.acmeRealm.id(), alice.id(), PASSWORD);

		this.clientService.create(
				this.acmeRealm.id(),
				"acme-spa",
				new OAuth2ClientSettings(
						"Acme SPA",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
						List.of(SPA_REDIRECT),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						false,
						900,
						3600,
						OAuth2ApplicationType.SPA,
						true,
						null,
						List.of(SPA_ORIGIN),
						null,
						null,
						null,
						null,
						null
				)
		);

		this.clientService.create(
				this.globexRealm.id(),
				"globex-spa",
				new OAuth2ClientSettings(
						"Globex SPA",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of(GLOBEX_ORIGIN + "/callback"),
						List.of(),
						List.of("openid"),
						true,
						false,
						false,
						900,
						3600,
						OAuth2ApplicationType.SPA,
						true,
						null,
						List.of(GLOBEX_ORIGIN),
						null,
						null,
						null,
						null,
						null
				)
		);
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
		this.jwkKeyRepository.deleteAll();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.clientService.findAllByRealm(realm.id())
						.forEach(c -> this.clientService.delete(realm.id(), c.id()));
				this.userService.findAllByRealm(realm.id()).forEach(u -> {
					this.credentialService.deleteAllForUser(realm.id(), u.id());
					this.userService.delete(realm.id(), u.id());
				});
				this.realmService.delete(realm.id());
			}
		}
	}

	@Test
	void publicMetadataAndJwksAllowWildcardCorsEvenWithEmptyAllowedWebOrigins() throws Exception {
		List<String> publicPaths = List.of(
				"/realms/" + this.emptyOriginsRealm.name() + "/.well-known/openid-configuration",
				"/.well-known/oauth-authorization-server/realms/" + this.emptyOriginsRealm.name(),
				"/realms/" + this.emptyOriginsRealm.name() + "/oauth2/jwks"
		);

		for (String path : publicPaths) {
			this.mockMvc.perform(options(path)
							.header(HttpHeaders.ORIGIN, "https://any-spa.example.org")
							.header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "GET")
							.header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "Cache-Control, Pragma, If-None-Match"))
					.andExpect(status().isOk())
					.andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, "*"))
					.andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS));

			this.mockMvc.perform(get(path)
							.header(HttpHeaders.ORIGIN, "https://any-spa.example.org"))
					.andExpect(status().isOk())
					.andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, "*"))
					.andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS));
		}
	}

	@Test
	void tokenAndUserInfoEnforceNormalizedAllowedOriginsAndIsolateRealms() throws Exception {
		// Preflight with mixed-case registered origin and ergonomic headers
		this.mockMvc.perform(options("/realms/acme/oauth2/token")
						.header(HttpHeaders.ORIGIN, "HTTPS://APP.EXAMPLE.COM")
						.header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
						.header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "Content-Type, Cache-Control, X-Requested-With"))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, "HTTPS://APP.EXAMPLE.COM"))
				.andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_HEADERS, containsString("Cache-Control")))
				.andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_HEADERS, containsString("X-Requested-With")))
				.andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS));

		this.mockMvc.perform(options("/realms/acme/userinfo")
						.header(HttpHeaders.ORIGIN, SPA_ORIGIN)
						.header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "GET")
						.header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "Authorization, Cache-Control, X-Requested-With"))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, SPA_ORIGIN));

		// Unregistered origin is rejected on preflight
		this.mockMvc.perform(options("/realms/acme/oauth2/token")
						.header(HttpHeaders.ORIGIN, UNREGISTERED_ORIGIN)
						.header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST"))
				.andExpect(status().isForbidden())
				.andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));

		this.mockMvc.perform(options("/realms/acme/userinfo")
						.header(HttpHeaders.ORIGIN, UNREGISTERED_ORIGIN)
						.header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "GET"))
				.andExpect(status().isForbidden())
				.andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));

		// Cross-realm origin isolation: Globex origin rejected on Acme, accepted on Globex
		this.mockMvc.perform(options("/realms/acme/oauth2/token")
						.header(HttpHeaders.ORIGIN, GLOBEX_ORIGIN)
						.header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST"))
				.andExpect(status().isForbidden())
				.andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));

		this.mockMvc.perform(options("/realms/globex/oauth2/token")
						.header(HttpHeaders.ORIGIN, GLOBEX_ORIGIN)
						.header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST"))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, GLOBEX_ORIGIN));

		// Full PKCE exchange with actual POST /oauth2/token and GET /userinfo CORS headers
		Cookie aliceSession = login("acme", "alice");
		String verifier = "cors-pkce-verifier-" + UUID.randomUUID() + "-0123456789";
		String challenge = s256Challenge(verifier);
		MvcResult authResult = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(aliceSession)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-spa")
						.queryParam("redirect_uri", SPA_REDIRECT)
						.queryParam("scope", "openid profile")
						.queryParam("state", "st-cors")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String code = UriComponentsBuilder.fromUriString(authResult.getResponse().getRedirectedUrl())
				.build().getQueryParams().getFirst("code");

		MvcResult tokenResult = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.header(HttpHeaders.ORIGIN, SPA_ORIGIN)
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("client_id", "acme-spa")
						.param("code", code)
						.param("redirect_uri", SPA_REDIRECT)
						.param("code_verifier", verifier))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, SPA_ORIGIN))
				.andReturn();
		JsonNode tokenBody = JSON_MAPPER.readTree(tokenResult.getResponse().getContentAsString());
		String accessToken = tokenBody.get("access_token").asString();

		this.mockMvc.perform(get("/realms/acme/userinfo")
						.header(HttpHeaders.ORIGIN, SPA_ORIGIN)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, SPA_ORIGIN));

		this.mockMvc.perform(get("/realms/acme/userinfo")
						.header(HttpHeaders.ORIGIN, UNREGISTERED_ORIGIN)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
				.andExpect(status().isForbidden())
				.andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
	}

	private Cookie login(String realmSlug, String username) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/" + realmSlug + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie cookie = result.getResponse().getCookie("SESSION");
		assertThat(cookie).isNotNull();
		return cookie;
	}

	private static String s256Challenge(String verifier) throws Exception {
		byte[] digest = MessageDigest.getInstance("SHA-256")
				.digest(verifier.getBytes(StandardCharsets.US_ASCII));
		return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
	}

}
