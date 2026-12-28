package com.yigitucun.warden.admin.web;

import java.util.List;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.role.infrastructure.RoleRepository;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class AdminClientControllerIntegrationTest extends AbstractIntegrationTest {

	private static final String VALID_PASSWORD = "correct-horse-battery-staple";
	private static final Pattern ONE_TIME_SECRET_PATTERN = Pattern.compile(
			"<code class=\"font-mono text-xs text-foreground break-all select-all\">([^<]+)</code>");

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
	private RoleService roleService;

	@Autowired
	private RoleRepository roleRepository;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private OAuth2Client acmeConfidentialClient;
	private String acmeConfidentialInitialSecret;
	private OAuth2Client acmePublicClient;
	private OAuth2Client globexClient;

	@BeforeEach
	void setUp() {
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		credentialService.setPassword(masterRealm.id(), admin.id(), VALID_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), admin.id(), adminRole.id());

		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");

		User alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		credentialService.setPassword(acmeRealm.id(), alice.id(), VALID_PASSWORD);

		OAuth2ClientWithSecret confidential = clientService.create(
				acmeRealm.id(),
				"acme-web",
				new OAuth2ClientSettings(
						"Acme Web App",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
						List.of("https://acme.example.com/callback"),
						List.of("https://acme.example.com/"),
						List.of("openid", "profile", "email"),
						true,
						false,
						900,
						2_592_000
				)
		);
		acmeConfidentialClient = confidential.client();
		acmeConfidentialInitialSecret = confidential.rawClientSecret();

		acmePublicClient = clientService.create(
				acmeRealm.id(),
				"acme-spa",
				new OAuth2ClientSettings(
						"Acme SPA",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("http://localhost:3000/callback"),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						900,
						2_592_000
				)
		).client();

		globexClient = clientService.create(
				globexRealm.id(),
				"globex-api",
				new OAuth2ClientSettings(
						"Globex API",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of("api.read"),
						false,
						false,
						900,
						2_592_000
				)
		).client();
	}

	@AfterEach
	void tearDown() {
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
		userService.findAllByRealm(masterRealm.id()).forEach(user -> {
			credentialService.deleteAllForUser(masterRealm.id(), user.id());
			userService.delete(masterRealm.id(), user.id());
		});
		roleRepository.deleteAll();
	}

	@Test
	void unauthenticatedAccessRedirectsToMasterLogin() throws Exception {
		mockMvc.perform(get("/admin/realms/acme/clients"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/master/login"));

		mockMvc.perform(get("/admin/realms/acme/clients/new"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/master/login"));

		mockMvc.perform(get("/admin/realms/acme/clients/" + acmeConfidentialClient.id()))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/master/login"));
	}

	@Test
	void listClientsShowsOnlyActiveRealmClientsWithDesignTokens() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		mockMvc.perform(get("/admin/realms/acme/clients").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<title>OAuth2 Clients - Warden Admin</title>")))
				.andExpect(content().string(containsString("Create client")))
				.andExpect(content().string(containsString("acme-web")))
				.andExpect(content().string(containsString("Acme Web App")))
				.andExpect(content().string(containsString("acme-spa")))
				.andExpect(content().string(containsString("font-mono text-xs")))
				.andExpect(content().string(containsString("tabular-nums")))
				.andExpect(content().string(containsString("hx-headers=")))
				.andExpect(content().string(not(containsString("globex-api"))))
				.andExpect(content().string(not(containsString(globexClient.id().toString()))));

		mockMvc.perform(get("/admin/realms/does-not-exist/clients").cookie(sessionCookie))
				.andExpect(status().isNotFound());
	}

	@Test
	void createConfidentialClientDisplaysOneTimeSecretOnceAndHidesOnRefresh() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		mockMvc.perform(post("/admin/realms/acme/clients")
						.cookie(sessionCookie)
						.param("clientId", "no-csrf-client")
						.param("clientName", "No CSRF"))
				.andExpect(status().isForbidden());

		MvcResult createResult = mockMvc.perform(post("/admin/realms/acme/clients")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("clientId", "acme-backend")
						.param("clientName", "Acme Backend Service")
						.param("clientType", "confidential")
						.param("authenticationMethods", "client_secret_basic")
						.param("grantTypes", "authorization_code", "refresh_token")
						.param("redirectUris", "https://backend.acme.test/cb")
						.param("scopes", "openid profile")
						.param("requirePkce", "true")
						.param("accessTokenTtlSeconds", "900")
						.param("refreshTokenTtlSeconds", "86400"))
				.andExpect(status().isOk())
				.andReturn();

		String redirectUrl = createResult.getResponse().getHeader("HX-Redirect");
		assertThat(redirectUrl).startsWith("/admin/realms/acme/clients/");

		OAuth2Client created = clientService.findByClientId(acmeRealm.id(), "acme-backend").orElseThrow();
		assertThat(redirectUrl).isEqualTo("/admin/realms/acme/clients/" + created.id());
		assertThat(created.isPublic()).isFalse();

		MvcResult firstDetail = mockMvc.perform(get(redirectUrl).cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"one-time-client-secret\"")))
				.andExpect(content().string(containsString("Copy this client secret now")))
				.andReturn();

		String firstHtml = firstDetail.getResponse().getContentAsString();
		String extractedSecret = extractOneTimeSecret(firstHtml);
		assertThat(extractedSecret).isNotBlank();
		assertThat(clientService.verifySecret(acmeRealm.id(), created.id(), extractedSecret)).isTrue();

		mockMvc.perform(get(redirectUrl).cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("id=\"one-time-client-secret\""))))
				.andExpect(content().string(not(containsString(extractedSecret))));
	}

	@Test
	void publicClientDetailHidesSecretSectionAndRejectsSecretRotation() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		mockMvc.perform(get("/admin/realms/acme/clients/" + acmePublicClient.id()).cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Acme SPA")))
				.andExpect(content().string(containsString("Generic OAuth2 Client")))
				.andExpect(content().string(not(containsString("id=\"client-secret-section\""))))
				.andExpect(content().string(not(containsString("Rotate secret"))));

		mockMvc.perform(get("/admin/realms/acme/clients/" + acmePublicClient.id())
						.param("tab", "credentials")
						.cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Public")));

		mockMvc.perform(post("/admin/realms/acme/clients/" + acmePublicClient.id() + "/secret/rotate")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Public clients do not have a client secret.")));
	}

	@Test
	void createRejectsDuplicateWith409AndInvalidInputsWith422() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		mockMvc.perform(post("/admin/realms/acme/clients")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("clientId", "acme-web")
						.param("clientName", "Duplicate")
						.param("clientType", "confidential")
						.param("authenticationMethods", "client_secret_basic")
						.param("grantTypes", "client_credentials")
						.param("accessTokenTtlSeconds", "900")
						.param("refreshTokenTtlSeconds", "86400"))
				.andExpect(status().isConflict())
				.andExpect(content().string(containsString("already exists in this realm")));

		mockMvc.perform(post("/admin/realms/acme/clients")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("clientId", "bad-uri-client")
						.param("clientName", "Bad URI")
						.param("clientType", "confidential")
						.param("authenticationMethods", "client_secret_basic")
						.param("grantTypes", "authorization_code")
						.param("redirectUris", "http://evil.example.com/cb")
						.param("requirePkce", "true")
						.param("accessTokenTtlSeconds", "900")
						.param("refreshTokenTtlSeconds", "86400"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("HTTPS or localhost HTTP")));

		mockMvc.perform(post("/admin/realms/acme/clients")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("clientId", "public-no-pkce")
						.param("clientName", "Public No PKCE")
						.param("clientType", "public")
						.param("grantTypes", "authorization_code")
						.param("redirectUris", "https://spa.acme.test/cb")
						.param("requirePkce", "false")
						.param("accessTokenTtlSeconds", "900")
						.param("refreshTokenTtlSeconds", "86400"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Public clients must require PKCE.")));
	}

	@Test
	void updateEnableDisableRotateSecretAndDeleteClient() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		mockMvc.perform(post("/admin/realms/acme/clients/" + acmeConfidentialClient.id())
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("clientName", "Acme Web Updated")
						.param("authenticationMethods", "client_secret_basic", "client_secret_post")
						.param("grantTypes", "authorization_code", "refresh_token")
						.param("redirectUris", "https://acme.example.com/cb1\nhttps://acme.example.com/cb2")
						.param("scopes", "openid profile email offline_access")
						.param("requirePkce", "true")
						.param("requireConsent", "true")
						.param("accessTokenTtlSeconds", "1800")
						.param("refreshTokenTtlSeconds", "604800"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Client settings updated.")));

		OAuth2Client updated = clientService.getById(acmeRealm.id(), acmeConfidentialClient.id());
		assertThat(updated.clientName()).isEqualTo("Acme Web Updated");
		assertThat(updated.redirectUris()).containsExactly("https://acme.example.com/cb1", "https://acme.example.com/cb2");
		assertThat(updated.requireConsent()).isTrue();
		assertThat(updated.accessTokenTtlSeconds()).isEqualTo(1800);

		MvcResult rotateResult = mockMvc.perform(
						post("/admin/realms/acme/clients/" + acmeConfidentialClient.id() + "/secret/rotate")
								.cookie(sessionCookie)
								.with(csrf())
								.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"one-time-client-secret\"")))
				.andReturn();

		String rotatedSecret = extractOneTimeSecret(rotateResult.getResponse().getContentAsString());
		assertThat(rotatedSecret).isNotBlank().isNotEqualTo(acmeConfidentialInitialSecret);
		assertThat(clientService.verifySecret(acmeRealm.id(), acmeConfidentialClient.id(), rotatedSecret)).isTrue();
		assertThat(clientService.verifySecret(acmeRealm.id(), acmeConfidentialClient.id(), acmeConfidentialInitialSecret)).isFalse();

		mockMvc.perform(get("/admin/realms/acme/clients/" + acmeConfidentialClient.id()).cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString(rotatedSecret))));

		mockMvc.perform(post("/admin/realms/acme/clients/" + acmeConfidentialClient.id() + "/status")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("enabled", "false")
						.param("view", "detail"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Client disabled.")))
				.andExpect(content().string(containsString("id=\"client-header-status-badge\"")))
				.andExpect(content().string(containsString("hx-swap-oob=\"outerHTML\"")))
				.andExpect(content().string(containsString("Disabled")));
		assertThat(clientService.getById(acmeRealm.id(), acmeConfidentialClient.id()).enabled()).isFalse();

		mockMvc.perform(delete("/admin/realms/acme/clients/" + acmeConfidentialClient.id())
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Redirect", "/admin/realms/acme/clients"));
		assertThat(clientService.findById(acmeRealm.id(), acmeConfidentialClient.id())).isEmpty();
	}

	@Test
	void crossRealmClientAccessUpdateRotateStatusAndDeleteReturn404() throws Exception {
		Cookie sessionCookie = loginAsAlice();
		UUID globexClientId = globexClient.id();

		mockMvc.perform(get("/admin/realms/acme/clients/" + globexClientId).cookie(sessionCookie))
				.andExpect(status().isNotFound());

		mockMvc.perform(post("/admin/realms/acme/clients/" + globexClientId)
						.cookie(sessionCookie)
						.with(csrf())
						.param("clientName", "Hijacked")
						.param("authenticationMethods", "client_secret_basic")
						.param("grantTypes", "client_credentials")
						.param("accessTokenTtlSeconds", "900")
						.param("refreshTokenTtlSeconds", "86400"))
				.andExpect(status().isNotFound());

		mockMvc.perform(post("/admin/realms/acme/clients/" + globexClientId + "/status")
						.cookie(sessionCookie)
						.with(csrf())
						.param("enabled", "false"))
				.andExpect(status().isNotFound());

		mockMvc.perform(post("/admin/realms/acme/clients/" + globexClientId + "/secret/rotate")
						.cookie(sessionCookie)
						.with(csrf()))
				.andExpect(status().isNotFound());

		mockMvc.perform(delete("/admin/realms/acme/clients/" + globexClientId)
						.cookie(sessionCookie)
						.with(csrf()))
				.andExpect(status().isNotFound());

		OAuth2Client stillIntact = clientService.getById(globexRealm.id(), globexClientId);
		assertThat(stillIntact.clientName()).isEqualTo("Globex API");
		assertThat(stillIntact.enabled()).isTrue();
	}

	@Test
	void createClientNewEndpointRedirectsToListModalAndListRendersAutoOpenDialog() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		mockMvc.perform(get("/admin/realms/acme/clients/new").cookie(sessionCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/acme/clients?create=1"));

		MvcResult page = mockMvc.perform(get("/admin/realms/acme/clients")
						.param("create", "1")
						.cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"create-client-dialog\"")))
				.andExpect(content().string(containsString("data-auto-open-dialog=\"true\"")))
				.andExpect(content().string(not(containsString("id=\"modal-client-id\""))))
				.andExpect(content().string(not(containsString("data-client-name-slug-source"))))
				.andExpect(content().string(containsString("name=\"thirdParty\"")))
				.andExpect(content().string(not(containsString("name=\"thirdParty\" value=\"false\""))))
				.andReturn();

		String html = page.getResponse().getContentAsString();
		assertThat(html).doesNotMatch("(?i)<script(?![^>]*\\bsrc=)[^>]*>");
		assertThat(html).doesNotMatch("(?i)\\son[a-z]+\\s*=");
	}

	@Test
	void quickCreateModalAppliesApplicationTypePresetsForcesThirdPartyConsentAndRevealsSecretOnce() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		// 1. REGULAR_WEB (confidential, one-time secret revealed once on detail page)
		MvcResult webCreate = mockMvc.perform(post("/admin/realms/acme/clients")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("quickCreate", "true")
						.param("clientName", "Acme Portal")
						.param("clientId", "acme-portal")
						.param("applicationType", "REGULAR_WEB"))
				.andExpect(status().isOk())
				.andReturn();
		String webRedirect = webCreate.getResponse().getHeader("HX-Redirect");
		OAuth2Client webClient = clientService.findByClientId(acmeRealm.id(), "acme-portal").orElseThrow();
		assertThat(webRedirect).isEqualTo("/admin/realms/acme/clients/" + webClient.id());
		assertThat(webClient.isPublic()).isFalse();
		assertThat(webClient.firstParty()).isTrue();
		assertThat(webClient.requireConsent()).isFalse();
		assertThat(webClient.requirePkce()).isTrue();
		assertThat(webClient.redirectUris()).isEmpty();

		MvcResult firstDetail = mockMvc.perform(get(webRedirect).cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"one-time-client-secret\"")))
				.andReturn();
		String secret = extractOneTimeSecret(firstDetail.getResponse().getContentAsString());
		assertThat(clientService.verifySecret(acmeRealm.id(), webClient.id(), secret)).isTrue();
		mockMvc.perform(get(webRedirect).cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("id=\"one-time-client-secret\""))));

		// 2. SPA with thirdParty=true (public, no secret, requireConsent=true)
		MvcResult spaCreate = mockMvc.perform(post("/admin/realms/acme/clients")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("quickCreate", "true")
						.param("clientName", "Partner SPA")
						.param("clientId", "partner-spa")
						.param("applicationType", "SPA")
						.param("thirdParty", "true"))
				.andExpect(status().isOk())
				.andReturn();
		OAuth2Client spaClient = clientService.findByClientId(acmeRealm.id(), "partner-spa").orElseThrow();
		assertThat(spaClient.isPublic()).isTrue();
		assertThat(spaClient.firstParty()).isFalse();
		assertThat(spaClient.requireConsent()).isTrue();
		assertThat(spaClient.requirePkce()).isTrue();
		mockMvc.perform(get(spaCreate.getResponse().getHeader("HX-Redirect")).cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("id=\"one-time-client-secret\""))));

		// 3. M2M (client_credentials only, confidential)
		mockMvc.perform(post("/admin/realms/acme/clients")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("quickCreate", "true")
						.param("clientName", "Billing Worker")
						.param("clientId", "billing-worker")
						.param("applicationType", "M2M"))
				.andExpect(status().isOk());
		OAuth2Client m2mClient = clientService.findByClientId(acmeRealm.id(), "billing-worker").orElseThrow();
		assertThat(m2mClient.grantTypes()).containsExactly("client_credentials");
		assertThat(m2mClient.isPublic()).isFalse();
		assertThat(m2mClient.requirePkce()).isFalse();

		// 4. Duplicate client ID returns 409 modal form fragment
		mockMvc.perform(post("/admin/realms/acme/clients")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("quickCreate", "true")
						.param("clientName", "Duplicate Portal")
						.param("clientId", "acme-portal")
						.param("applicationType", "REGULAR_WEB"))
				.andExpect(status().isConflict())
				.andExpect(content().string(containsString("id=\"create-client-modal-form\"")))
				.andExpect(content().string(containsString("data-dialog-error=\"true\"")));

		// 5. Omitting clientId auto-generates 32-char Base62 IDs, distinct even for identical names
		MvcResult auto1 = mockMvc.perform(post("/admin/realms/acme/clients")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("quickCreate", "true")
						.param("clientName", "Same Name App")
						.param("applicationType", "SPA")
						.param("thirdParty", "true"))
				.andExpect(status().isOk())
				.andReturn();
		MvcResult auto2 = mockMvc.perform(post("/admin/realms/acme/clients")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("quickCreate", "true")
						.param("clientName", "Same Name App")
						.param("applicationType", "REGULAR_WEB"))
				.andExpect(status().isOk())
				.andReturn();

		java.util.UUID id1 = java.util.UUID.fromString(
				auto1.getResponse().getHeader("HX-Redirect").substring("/admin/realms/acme/clients/".length()));
		java.util.UUID id2 = java.util.UUID.fromString(
				auto2.getResponse().getHeader("HX-Redirect").substring("/admin/realms/acme/clients/".length()));
		OAuth2Client autoClient1 = clientService.getById(acmeRealm.id(), id1);
		OAuth2Client autoClient2 = clientService.getById(acmeRealm.id(), id2);
		assertThat(autoClient1.clientId()).matches("^[0-9A-Za-z]{32}$");
		assertThat(autoClient2.clientId()).matches("^[0-9A-Za-z]{32}$");
		assertThat(autoClient1.clientId()).isNotEqualTo(autoClient2.clientId());
		assertThat(autoClient1.firstParty()).isFalse();
		assertThat(autoClient1.requireConsent()).isTrue();
	}

	@Test
	void detailHeaderDangerZoneAndUrlsApplicationIdsWork() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		// Detail page shows 2-line header (size-12 monogram, bare copy icon outside Client ID pill, single status badge), Danger Zone, and no Quickstart dialog
		MvcResult detailResult = mockMvc.perform(get("/admin/realms/acme/clients/" + acmeConfidentialClient.id())
						.cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("size-12 shrink-0 rounded-lg border border-border bg-muted/60")))
				.andExpect(content().string(containsString("id=\"client-header-status-badge\" class=\"inline-flex shrink-0\"")))
				.andExpect(content().string(containsString("data-copy-value=\"" + acmeConfidentialClient.clientId() + "\"")))
				.andExpect(content().string(containsString("rounded-md bg-muted px-2 py-0.5 font-mono text-xs text-foreground/90")))
				.andExpect(content().string(not(containsString("rounded-md border border-border bg-muted/40 px-2 py-0.5"))))
				.andExpect(content().string(not(containsString("id=\"client-quickstart-dialog\""))))
				.andExpect(content().string(not(containsString("data-quickstart-tabs"))))
				.andExpect(content().string(containsString("id=\"client-status-section\"")))
				.andExpect(content().string(containsString("id=\"client-danger-section\"")))
				.andExpect(content().string(containsString("border-destructive/35")))
				.andExpect(content().string(containsString("<h3 class=\"text-sm font-semibold text-destructive\">")))
				.andExpect(content().string(not(containsString(acmeConfidentialInitialSecret))))
				.andExpect(content().string(not(containsString("<div class=\"border-t pt-4 space-y-2 max-w-md\">"))))
				.andReturn();
		String detailHtml = detailResult.getResponse().getContentAsString();
		String statusSectionHtml = detailHtml.substring(
				detailHtml.indexOf("id=\"client-status-section\""),
				detailHtml.indexOf("id=\"client-danger-section\"")
		);
		assertThat(statusSectionHtml).contains("text-destructive");
		assertThat(statusSectionHtml).contains("Disable client");
		assertThat(detailHtml).doesNotMatch("(?i)<script(?![^>]*\\bsrc=)[^>]*>");
		assertThat(detailHtml).doesNotMatch("(?i)\\son[a-z]+\\s*=");

		// URLs tab: invalid Android fingerprint returns 422 and preserves entered values without losing state
		mockMvc.perform(post("/admin/realms/acme/clients/" + acmeConfidentialClient.id() + "/urls")
						.cookie(sessionCookie)
						.with(csrf())
						.param("redirectUris", "https://acme.example.com/callback")
						.param("iosTeamId", "AB12CD34EF")
						.param("iosBundleId", "com.acme.ios")
						.param("androidPackageName", "com.acme.android")
						.param("androidSha256Fingerprints", "not-a-fingerprint"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("AB12CD34EF")))
				.andExpect(content().string(containsString("com.acme.android")))
				.andExpect(content().string(containsString("not-a-fingerprint")))
				.andExpect(content().string(containsString("Android SHA-256 fingerprint")));

		// URLs tab: valid iOS & Android application IDs persist cleanly (normalized uppercase & deduplicated)
		String fpLower = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99";
		String fpUpper = fpLower.toUpperCase(java.util.Locale.ROOT);
		mockMvc.perform(post("/admin/realms/acme/clients/" + acmeConfidentialClient.id() + "/urls")
						.cookie(sessionCookie)
						.with(csrf())
						.param("redirectUris", "https://acme.example.com/callback")
						.param("iosTeamId", "AB12CD34EF")
						.param("iosBundleId", "com.acme.ios")
						.param("androidPackageName", "com.acme.android")
						.param("androidSha256Fingerprints", fpLower + "\n" + fpUpper))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/acme/clients/" + acmeConfidentialClient.id() + "?tab=urls"));

		OAuth2Client updated = clientService.getById(acmeRealm.id(), acmeConfidentialClient.id());
		assertThat(updated.iosTeamId()).isEqualTo("AB12CD34EF");
		assertThat(updated.iosBundleId()).isEqualTo("com.acme.ios");
		assertThat(updated.androidPackageName()).isEqualTo("com.acme.android");
		assertThat(updated.androidSha256Fingerprints()).isEqualTo(fpUpper);

		// URLs tab renders both iOS and Android fields cleanly with strict CSP
		MvcResult urlsResult = mockMvc.perform(get("/admin/realms/acme/clients/" + acmeConfidentialClient.id())
						.param("tab", "urls")
						.cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data-app-ids-root")))
				.andExpect(content().string(containsString("AB12CD34EF")))
				.andExpect(content().string(containsString("com.acme.android")))
				.andExpect(content().string(containsString(fpUpper)))
				.andReturn();
		String urlsHtml = urlsResult.getResponse().getContentAsString();
		assertThat(urlsHtml).doesNotMatch("(?i)<script(?![^>]*\\bsrc=)[^>]*>");
		assertThat(urlsHtml).doesNotMatch("(?i)\\son[a-z]+\\s*=");
	}

	@Test
	void draftClientAuthorizeFailsClosedAndDetailEscapesUntrustedContent() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		// Modal form carries reset marker for clean close/reopen after HTMX errors
		mockMvc.perform(get("/admin/realms/acme/clients")
						.param("create", "1")
						.cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data-create-client-modal-form=\"true\"")));

		// Create draft REGULAR_WEB client (empty redirectUris)
		mockMvc.perform(post("/admin/realms/acme/clients")
						.cookie(sessionCookie)
						.with(csrf())
						.param("quickCreate", "true")
						.param("clientName", "Draft Web App")
						.param("clientId", "draft-web-auth-check")
						.param("applicationType", "REGULAR_WEB"))
				.andExpect(status().is3xxRedirection());

		// /oauth2/authorize with draft client (no redirect_uri configured) must fail closed with HTTP 400, never 500
		MvcResult draftAuthorize = mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.queryParam("response_type", "code")
						.queryParam("client_id", "draft-web-auth-check")
						.queryParam("redirect_uri", "https://evil.example/cb")
						.queryParam("scope", "openid"))
				.andExpect(status().isBadRequest())
				.andReturn();
		assertThat(draftAuthorize.getResponse().getErrorMessage())
				.isEqualTo("[invalid_request] OAuth 2.0 Parameter: client_id");

		// Client with HTML/script/quote characters must be safely escaped in detail header
		String xssName = "Acme \"Quote\" <script>alert(1)</script>";
		OAuth2Client xssClient = clientService.create(
				acmeRealm.id(),
				"xss-detail-check",
				new OAuth2ClientSettings(
						xssName,
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("https://acme.example.com/cb?a='b'"),
						List.of(),
						List.of("openid"),
						true, false, false, 900, 3600,
						OAuth2ApplicationType.REGULAR_WEB, true, null,
						List.of(), null, null, null, null, null
				)
		).client();

		MvcResult xssDetail = mockMvc.perform(get("/admin/realms/acme/clients/" + xssClient.id())
						.cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("<script>alert(1)</script>"))))
				.andExpect(content().string(containsString("&lt;script&gt;alert(1)&lt;/script&gt;")))
				.andReturn();
		String xssHtml = xssDetail.getResponse().getContentAsString();
		assertThat(xssHtml).doesNotMatch("(?i)<script(?![^>]*\\bsrc=)[^>]*>");
		assertThat(xssHtml).doesNotMatch("(?i)\\son[a-z]+\\s*=");
	}

	private Cookie loginAsAlice() throws Exception {
		MvcResult loginResult = mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", "admin")
						.param("password", VALID_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

	private static String extractOneTimeSecret(String html) {
		Matcher matcher = ONE_TIME_SECRET_PATTERN.matcher(html);
		assertThat(matcher.find()).isTrue();
		return matcher.group(1);
	}

}
