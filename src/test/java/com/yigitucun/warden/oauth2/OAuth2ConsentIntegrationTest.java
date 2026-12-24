package com.yigitucun.warden.oauth2;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.application.RealmBrandingUpdate;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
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
import org.springframework.web.util.UriComponents;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class OAuth2ConsentIntegrationTest extends AbstractIntegrationTest {

	private static final String USER_PASSWORD = "correct-horse-battery-staple";
	private static final String REDIRECT_URI = "https://app.acme.test/callback";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
	};
	private static final Pattern INLINE_SCRIPT_PATTERN = Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_STYLE_TAG_PATTERN = Pattern.compile("<style\\b", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_EVENT_HANDLER_PATTERN = Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private RealmBrandingService realmBrandingService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;
	private User bob;
	private OAuth2ClientWithSecret acmeConsentClient;
	private OAuth2ClientWithSecret globexClient;

	@BeforeEach
	void setUp() {
		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		this.globexRealm = this.realmService.create("globex", "Globex Inc");

		this.realmBrandingService.save(this.acmeRealm.id(), new RealmBrandingUpdate(
				"Acme Identity",
				"https://cdn.acme.test/logo.svg",
				null,
				"https://cdn.acme.test/favicon.ico",
				"#2563eb",
				null,
				null,
				null,
				null,
				null,
				"lg",
				"mailto:support@acme.test",
				"https://acme.test/privacy",
				null,
				"Acme Consent Footer"
		));

		this.alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		this.credentialService.setPassword(this.acmeRealm.id(), this.alice.id(), USER_PASSWORD);

		this.bob = this.userService.create(this.acmeRealm.id(), "bob", "bob@acme.test", "Bob", "Jones");
		this.credentialService.setPassword(this.acmeRealm.id(), this.bob.id(), USER_PASSWORD);

		this.acmeConsentClient = this.clientService.create(
				this.acmeRealm.id(),
				"acme-consent",
				new OAuth2ClientSettings(
						"Acme Consent App",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(
								OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE,
								OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN
						),
						List.of(REDIRECT_URI),
						List.of(),
						List.of("openid", "profile", "email", "groups"),
						true,
						true,
						900,
						2_592_000
				)
		);

		this.globexClient = this.clientService.create(
				this.globexRealm.id(),
				"globex-app",
				new OAuth2ClientSettings(
						"Globex App",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("https://app.globex.test/callback"),
						List.of(),
						List.of("openid", "profile"),
						true,
						true,
						900,
						2_592_000
				)
		);

		this.jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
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
	void consentFlowRendersBrandedPageApprovesSubsetReconsentsAndRevokesFromAccountPortal() throws Exception {
		Cookie aliceSession = login("acme", "alice", USER_PASSWORD);
		String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-consent-1";
		String challenge = s256Challenge(verifier);

		// 1. Authorization request redirects to custom realm consent page (not DefaultConsentPage)
		MvcResult authRedirect = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(aliceSession)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-consent")
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid profile email")
						.queryParam("state", "client-state-1")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		String consentLocation = authRedirect.getResponse().getHeader(HttpHeaders.LOCATION);
		assertThat(consentLocation).isNotBlank();
		URI consentUri = URI.create(consentLocation);
		assertThat(consentUri.getPath()).isEqualTo("/realms/acme/oauth2/consent");

		UriComponents consentParams = UriComponentsBuilder.fromUri(consentUri).build();
		String serverState = URLDecoder.decode(consentParams.getQueryParams().getFirst("state"), StandardCharsets.UTF_8);
		assertThat(serverState).isNotBlank();

		// 2. Render custom consent page: branded, CSP-safe, echoes state/client_id/CSRF, no openid checkbox
		MvcResult consentPage = this.mockMvc.perform(get(consentUri)
						.cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Acme Identity")))
				.andExpect(content().string(containsString("Acme Consent App")))
				.andExpect(content().string(containsString("Acme Consent Footer")))
				.andExpect(content().string(containsString("action=\"/realms/acme/oauth2/authorize\"")))
				.andExpect(content().string(containsString("name=\"client_id\" value=\"acme-consent\"")))
				.andExpect(content().string(containsString("name=\"state\" value=\"" + serverState + "\"")))
				.andExpect(content().string(containsString("name=\"_csrf\"")))
				.andExpect(content().string(containsString("value=\"profile\"")))
				.andExpect(content().string(containsString("value=\"email\"")))
				.andExpect(content().string(not(containsString("value=\"openid\""))))
				.andReturn();

		String consentHtml = consentPage.getResponse().getContentAsString();
		assertThat(consentHtml.indexOf("href=\"/realms/acme/branding.css\""))
				.isGreaterThan(consentHtml.indexOf("href=\"/css/main.css?v="));
		assertNoInlineScriptsOrStyles(consentHtml);

		// 3. Approve subset (only profile, not email)
		MvcResult approveResult = this.mockMvc.perform(post("/realms/acme/oauth2/authorize")
						.cookie(aliceSession)
						.with(csrf())
						.param("client_id", "acme-consent")
						.param("state", serverState)
						.param("scope", "profile"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		String callbackLocation = approveResult.getResponse().getHeader(HttpHeaders.LOCATION);
		assertThat(callbackLocation).startsWith(REDIRECT_URI);
		UriComponents callbackUri = UriComponentsBuilder.fromUriString(callbackLocation).build();
		String authCode = callbackUri.getQueryParams().getFirst("code");
		assertThat(authCode).isNotBlank();
		assertThat(callbackUri.getQueryParams().getFirst("state")).isEqualTo("client-state-1");

		// Exchange code and verify only approved scopes were granted
		MvcResult tokenResult = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("acme-consent", this.acmeConsentClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("code", authCode)
						.param("redirect_uri", REDIRECT_URI)
						.param("code_verifier", verifier))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> tokenBody = JSON_MAPPER.readValue(tokenResult.getResponse().getContentAsString(), MAP_TYPE);
		String grantedScope = String.valueOf(tokenBody.get("scope"));
		assertThat(grantedScope).contains("openid").contains("profile").doesNotContain("email");

		// 4. Re-consent for openid profile email: profile is shown as previously approved, email is requested
		MvcResult reconsentRedirect = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(aliceSession)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-consent")
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid profile email")
						.queryParam("state", "client-state-2")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		URI reconsentUri = URI.create(reconsentRedirect.getResponse().getHeader(HttpHeaders.LOCATION));
		assertThat(reconsentUri.getPath()).isEqualTo("/realms/acme/oauth2/consent");

		this.mockMvc.perform(get(reconsentUri)
						.cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Already granted permissions")))
				.andExpect(content().string(containsString("value=\"email\"")))
				.andExpect(content().string(not(containsString("value=\"profile\""))));

		// 5. Account Portal lists Connected Applications for alice
		this.mockMvc.perform(get("/realms/acme/account").param("tab", "apps").cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Acme Consent App")))
				.andExpect(content().string(containsString("acme-consent")))
				.andExpect(content().string(containsString("profile")));

		// 6. Another user (bob) cannot see or revoke alice's consent
		Cookie bobSession = login("acme", "bob", USER_PASSWORD);
		this.mockMvc.perform(get("/realms/acme/account").param("tab", "apps").cookie(bobSession))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("Acme Consent App"))));

		this.mockMvc.perform(post("/realms/acme/account/consents/" + this.acmeConsentClient.client().id() + "/revoke")
						.cookie(bobSession)
						.with(csrf()))
				.andExpect(status().isNotFound());

		// 7. Alice revokes her own consent via htmx -> audit log recorded & next auth prompts again
		this.mockMvc.perform(post("/realms/acme/account/consents/" + this.acmeConsentClient.client().id() + "/revoke")
						.cookie(aliceSession)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Application consent revoked.")))
				.andExpect(content().string(not(containsString("Acme Consent App"))));

		List<AuditLog> revokeLogs = this.auditLogService.findPageByRealm(
				this.acmeRealm.id(), AuditAction.OAUTH2_CONSENT_REVOKED.name(), 0, 10).items();
		assertThat(revokeLogs).hasSize(1);
		assertThat(revokeLogs.getFirst().targetType()).isEqualTo("OAUTH2_CONSENT");
		assertThat(revokeLogs.getFirst().targetId()).isEqualTo(this.acmeConsentClient.client().id().toString());
		assertThat(revokeLogs.getFirst().actorUsername()).isEqualTo("alice");

		// Next auth for openid profile prompts for consent again
		MvcResult afterRevokeRedirect = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(aliceSession)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-consent")
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid profile")
						.queryParam("state", "client-state-3")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(URI.create(afterRevokeRedirect.getResponse().getHeader(HttpHeaders.LOCATION)).getPath())
				.isEqualTo("/realms/acme/oauth2/consent");
	}

	@Test
	void denyingConsentRedirectsBackToClientWithAccessDeniedError() throws Exception {
		Cookie aliceSession = login("acme", "alice", USER_PASSWORD);
		String challenge = s256Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-deny-1");

		MvcResult authRedirect = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(aliceSession)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-consent")
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid profile")
						.queryParam("state", "deny-state-1")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		UriComponents consentParams = UriComponentsBuilder
				.fromUriString(authRedirect.getResponse().getHeader(HttpHeaders.LOCATION))
				.build();
		String serverState = URLDecoder.decode(consentParams.getQueryParams().getFirst("state"), StandardCharsets.UTF_8);

		// Submit deny form (no scope parameters)
		MvcResult denyResult = this.mockMvc.perform(post("/realms/acme/oauth2/authorize")
						.cookie(aliceSession)
						.with(csrf())
						.param("client_id", "acme-consent")
						.param("state", serverState))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		String redirectLocation = denyResult.getResponse().getHeader(HttpHeaders.LOCATION);
		assertThat(redirectLocation).startsWith(REDIRECT_URI);
		UriComponents callbackUri = UriComponentsBuilder.fromUriString(redirectLocation).build();
		assertThat(callbackUri.getQueryParams().getFirst("error")).isEqualTo("access_denied");
		assertThat(callbackUri.getQueryParams().getFirst("state")).isEqualTo("deny-state-1");
	}

	@Test
	void crossRealmClientOrRealmMismatchAndInvalidScopesAreRejected() throws Exception {
		Cookie aliceSession = login("acme", "alice", USER_PASSWORD);

		// Cross-realm client_id on acme consent endpoint -> 400
		this.mockMvc.perform(get("/realms/acme/oauth2/consent")
						.cookie(aliceSession)
						.queryParam("client_id", "globex-app")
						.queryParam("scope", "openid profile")
						.queryParam("state", "some-state"))
				.andExpect(status().isBadRequest());

		// Cross-realm access to globex consent endpoint by acme user -> 403
		this.mockMvc.perform(get("/realms/globex/oauth2/consent")
						.cookie(aliceSession)
						.queryParam("client_id", "globex-app")
						.queryParam("scope", "openid profile")
						.queryParam("state", "some-state"))
				.andExpect(status().isForbidden());

		// Disallowed scope on acme client -> 400
		this.mockMvc.perform(get("/realms/acme/oauth2/consent")
						.cookie(aliceSession)
						.queryParam("client_id", "acme-consent")
						.queryParam("scope", "openid super.admin")
						.queryParam("state", "some-state"))
				.andExpect(status().isBadRequest());
	}

	private Cookie login(String realmSlug, String username, String password) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/" + realmSlug + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

	private static String s256Challenge(String verifier) throws Exception {
		MessageDigest digest = MessageDigest.getInstance("SHA-256");
		byte[] hash = digest.digest(verifier.getBytes(StandardCharsets.US_ASCII));
		return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
	}

	private static void assertNoInlineScriptsOrStyles(String html) {
		assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find()).isFalse();
		assertThat(INLINE_STYLE_TAG_PATTERN.matcher(html).find()).isFalse();
		assertThat(INLINE_EVENT_HANDLER_PATTERN.matcher(html).find()).isFalse();
	}

}
