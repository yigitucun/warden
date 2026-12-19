package com.yigitucun.warden.admin.web;

import java.util.List;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.security.infrastructure.WardenRuntimeHints;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.predicate.RuntimeHintsPredicates;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class AdminControllerIntegrationTest extends AbstractIntegrationTest {

	private static final String VALID_PASSWORD = "correct-horse-battery-staple";

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private OAuth2ClientService oauth2ClientService;

	@Autowired
	private JwkKeyService jwkKeyService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private WardenLocalizer localizer;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;

	@BeforeEach
	void setUp() {
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role masterAdminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User masterAdmin = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		credentialService.setPassword(masterRealm.id(), masterAdmin.id(), VALID_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), masterAdmin.id(), masterAdminRole.id());

		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");
		alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		credentialService.setPassword(acmeRealm.id(), alice.id(), VALID_PASSWORD);
		oauth2ClientService.create(acmeRealm.id(), "acme-web", new OAuth2ClientSettings(
				"Acme Web",
				List.of(OAuth2ClientService.AUTH_METHOD_NONE),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
				List.of("https://acme.test/callback"),
				List.of(),
				List.of("openid", "profile"),
				true,
				false,
				300,
				3600
		));
		jwkKeyService.generateKey(acmeRealm.id());
	}

	@AfterEach
	void tearDown() {
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :realmId")
						.param("realmId", realm.id())
						.update();
				jdbcClient.sql("DELETE FROM roles WHERE realm_id = :realmId")
						.param("realmId", realm.id())
						.update();
				oauth2ClientService.findAllByRealm(realm.id())
						.forEach(client -> oauth2ClientService.delete(realm.id(), client.id()));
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
		jdbcClient.sql("DELETE FROM roles").update();
	}

	@Test
	void unauthenticatedAccessToAdminRedirectsToMasterLogin() throws Exception {
		mockMvc.perform(get("/admin"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/master/login"));

		mockMvc.perform(get("/admin/realms"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/master/login"));
	}

	@Test
	void staticJsAssetsArePubliclyAccessible() throws Exception {
		mockMvc.perform(get("/js/htmx.min.js"))
				.andExpect(status().isOk());
		mockMvc.perform(get("/js/basecoat.min.js"))
				.andExpect(status().isOk());
		mockMvc.perform(get("/js/sidebar.min.js"))
				.andExpect(status().isOk());
	}

	@Test
	void trailingSlashRedirectsToAdminOverview() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		mockMvc.perform(get("/admin/").cookie(sessionCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin"));
	}

	@Test
	void nonAdminUsersReceiveForbiddenOnAdminEndpoints() throws Exception {
		Role acmeAdminRole = roleService.create(acmeRealm.id(), Role.ADMIN_ROLE_NAME, "Acme admin");
		roleService.assignRoleToUser(acmeRealm.id(), alice.id(), acmeAdminRole.id());
		Cookie aliceCookie = login("acme", "alice");

		mockMvc.perform(get("/admin").cookie(aliceCookie))
				.andExpect(status().isForbidden());
		mockMvc.perform(get("/admin/realms/acme/roles").cookie(aliceCookie))
				.andExpect(status().isForbidden());

		User regularMasterUser = userService.create(masterRealm.id(), "viewer", "viewer@master.test", "Master", "Viewer");
		credentialService.setPassword(masterRealm.id(), regularMasterUser.id(), VALID_PASSWORD);
		Cookie viewerCookie = login("master", "viewer");

		mockMvc.perform(get("/admin").cookie(viewerCookie))
				.andExpect(status().isForbidden());
	}

	@Test
	void authenticatedUserRendersAdminLayoutAndOverviewMetrics() throws Exception {
		Cookie sessionCookie = loginAsMasterAdmin();

		mockMvc.perform(get("/admin").param("realm", acmeRealm.name()).cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<title>Overview - Warden Admin</title>")))
				.andExpect(content().string(containsString("src=\"/js/htmx.min.js\"")))
				.andExpect(content().string(containsString("src=\"/js/basecoat.min.js\"")))
				.andExpect(content().string(containsString("src=\"/js/sidebar.min.js\"")))
				.andExpect(content().string(not(containsString("https://unpkg.com"))))
				.andExpect(content().string(not(containsString("https://cdn."))))
				.andExpect(content().string(containsString("id=\"sidebar\"")))
				.andExpect(content().string(containsString("w-64 border-r bg-sidebar")))
				.andExpect(content().string(containsString("hx-boost=\"true\"")))
				.andExpect(content().string(containsString("hx-boost=\"false\"")))
				.andExpect(content().string(containsString("id=\"active-realm-select\"")))
				.andExpect(content().string(containsString("Realms")))
				.andExpect(content().string(containsString("Users")))
				.andExpect(content().string(containsString("Roles")))
				.andExpect(content().string(containsString("Clients")))
				.andExpect(content().string(containsString("Keys")))
				.andExpect(content().string(containsString("aria-current=\"page\"")))
				.andExpect(content().string(containsString("h-14 border-b px-6")))
				.andExpect(content().string(containsString("admin")))
				.andExpect(content().string(containsString("action=\"/realms/master/logout\"")))
				.andExpect(content().string(containsString("id=\"main-content\"")))
				.andExpect(content().string(containsString("max-w-6xl mx-auto px-6 py-6")))
				.andExpect(content().string(containsString("Total realms")))
				.andExpect(content().string(containsString("Acme Corp")));
	}

	@Test
	void realmSelectorSwitchesActiveRealmAndRejectsUnknownRealm() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		mockMvc.perform(get("/admin").param("realm", globexRealm.name()).cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Globex Inc")))
				.andExpect(content().string(containsString("href=\"/admin/realms/globex/users\"")))
				.andExpect(content().string(containsString("href=\"/admin/realms/globex/clients\"")))
				.andExpect(content().string(containsString("href=\"/admin/realms/globex/keys\"")));

		mockMvc.perform(get("/admin").param("realm", "unknown-realm").cookie(sessionCookie))
				.andExpect(status().isNotFound());
	}

	@Test
	void i18nLocalizerAndLoginTemplateResolveMessagesFromBundle() throws Exception {
		assertThat(localizer.lookup("login.action.signIn")).isEqualTo("Sign in");
		assertThat(localizer.text("login.pageTitle", "Acme Corp")).isEqualTo("Sign in - Acme Corp");
		assertThat(localizer.text("admin.pageTitle", "Overview")).isEqualTo("Overview - Warden Admin");
		assertThat(localizer.lookup("nonexistent.key")).isEqualTo("nonexistent.key");

		mockMvc.perform(get("/realms/acme/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<title>Sign in - Acme Corp</title>")))
				.andExpect(content().string(containsString("Sign in to your account")))
				.andExpect(content().string(containsString("Username")))
				.andExpect(content().string(containsString("Password")))
				.andExpect(content().string(containsString("Sign in")));
	}

	@Test
	void runtimeHintsIncludeMessagesResourcePattern() {
		RuntimeHints hints = new RuntimeHints();
		new WardenRuntimeHints().registerHints(hints, getClass().getClassLoader());

		assertThat(RuntimeHintsPredicates.resource().forResource("messages.properties")).accepts(hints);
		assertThat(RuntimeHintsPredicates.resource().forResource("messages_tr.properties")).accepts(hints);
	}

	private Cookie loginAsAlice() throws Exception {
		return loginAsMasterAdmin();
	}

	private Cookie loginAsMasterAdmin() throws Exception {
		return login("master", "admin");
	}

	private Cookie login(String realmName, String username) throws Exception {
		MvcResult loginResult = mockMvc.perform(post("/realms/" + realmName + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", VALID_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		Cookie sessionCookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

}
