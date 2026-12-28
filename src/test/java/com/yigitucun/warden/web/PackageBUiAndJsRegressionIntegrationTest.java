package com.yigitucun.warden.web;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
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
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class PackageBUiAndJsRegressionIntegrationTest extends AbstractIntegrationTest {

	private static final String PASSWORD = "correct-horse-battery-staple";

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private OrganizationService organizationService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm uiRealm;
	private User adminUser;
	private User portalUser;
	private Organization acmeOrg;

	@BeforeEach
	void setUp() {
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = this.roleService.getOrCreate(this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "Admin");
		this.adminUser = this.userService.findByUsername(this.masterRealm.id(), "pkgb-admin")
				.orElseGet(() -> this.userService.create(this.masterRealm.id(), "pkgb-admin", "pkgb-admin@warden.test", "Pkg", "Admin"));
		this.userService.unlock(this.masterRealm.id(), this.adminUser.id());
		this.credentialService.setPassword(this.masterRealm.id(), this.adminUser.id(), PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), this.adminUser.id(), adminRole.id());

		this.uiRealm = this.realmService.create("pkgb-ui", "Package B UI");
		this.uiRealm = this.realmService.updateSelfServiceSettings(this.uiRealm.id(), true, false, true);
		this.portalUser = this.userService.create(this.uiRealm.id(), "pkgb-user", "pkgb-user@acme.test", "Pkg", "User");
		this.credentialService.setPassword(this.uiRealm.id(), this.portalUser.id(), PASSWORD);
		this.acmeOrg = this.organizationService.create(this.uiRealm.id(), "acme-corp", "Acme Corp Display");
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :id").param("id", this.uiRealm.id()).update();
		this.jdbcClient.sql("DELETE FROM organizations WHERE realm_id = :id").param("id", this.uiRealm.id()).update();
		this.jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :id").param("id", this.uiRealm.id()).update();
		this.userService.delete(this.uiRealm.id(), this.portalUser.id());
		this.realmService.delete(this.uiRealm.id());
		this.userService.delete(this.masterRealm.id(), this.adminUser.id());
	}

	@Test
	void accountHeaderHasSignOutAdminExportLinksDisableBoostAndLocaleSwitchesDynamically() throws Exception {
		// Account portal includes CSRF-protected POST logout with hx-boost="false" and dynamic html lang
		Cookie userSession = login("pkgb-ui", "pkgb-user");
		this.mockMvc.perform(get("/realms/pkgb-ui/account").cookie(userSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<html lang=\"en\">")))
				.andExpect(content().string(containsString("action=\"/realms/pkgb-ui/logout\"")))
				.andExpect(content().string(containsString("hx-boost=\"false\"")))
				.andExpect(content().string(containsString("data-csrf-token=")))
				.andExpect(content().string(not(containsString("data-locale-switch="))))
				.andExpect(content().string(containsString("id=\"account-language-select\"")));

		// Switching to Turkish updates <html lang="tr">
		this.mockMvc.perform(get("/realms/pkgb-ui/account")
						.cookie(userSession)
						.cookie(new Cookie("WARDEN_LANG", "tr")))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<html lang=\"tr\">")))
				.andExpect(content().string(not(containsString("data-locale-switch="))))
				.andExpect(content().string(containsString("Çıkış yap")));

		// Admin realm detail page includes hx-boost="false" on export links, data-csrf-*, and locale switcher
		Cookie adminSession = login(Realm.MASTER_NAME, "pkgb-admin");
		this.mockMvc.perform(get("/admin/realms/pkgb-ui").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data-csrf-token=")))
				.andExpect(content().string(containsString("data-csrf-header=")))
				.andExpect(content().string(containsString("data-locale-switch=\"tr\"")))
				.andExpect(content().string(containsString("href=\"/admin/realms/pkgb-ui/export?format=json\"")))
				.andExpect(content().string(containsString("href=\"/admin/realms/pkgb-ui/export?format=yaml\"")))
				.andExpect(content().string(containsString("name=\"subFormat\"")))
				.andExpect(content().string(containsString("hx-boost=\"false\"")));
	}

	@Test
	void loginPageShowsOrgDisplayNameAndHidesSelfRegistrationInOrgContext() throws Exception {
		// Personal sign-in keeps self-registration visible
		this.mockMvc.perform(get("/realms/pkgb-ui/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("/realms/pkgb-ui/register")))
				.andExpect(content().string(containsString("data-locale-switch=\"tr\"")));

		// Organization sign-in via /login/organization displays org name (EN & TR) and hides Create an account
		MvcResult orgDiscovery = this.mockMvc.perform(post("/realms/pkgb-ui/login/organization")
						.with(csrf())
						.param("identifier", this.acmeOrg.name()))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie orgSession = orgDiscovery.getResponse().getCookie("SESSION");
		if (orgSession != null) {
			this.mockMvc.perform(get("/realms/pkgb-ui/login").cookie(orgSession))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("Signing in to Acme Corp Display")))
					.andExpect(content().string(not(containsString("/realms/pkgb-ui/register"))));

			this.mockMvc.perform(get("/realms/pkgb-ui/login")
							.cookie(orgSession)
							.param("lang", "tr"))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("<html lang=\"tr\">")))
					.andExpect(content().string(containsString("Giriş yapılan organizasyon: Acme Corp Display")))
					.andExpect(content().string(not(containsString("/realms/pkgb-ui/register"))));
		}
		else {
			var mockSession = (org.springframework.mock.web.MockHttpSession) orgDiscovery.getRequest().getSession(false);
			assertThat(mockSession).isNotNull();
			this.mockMvc.perform(get("/realms/pkgb-ui/login").session(mockSession))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("Signing in to Acme Corp Display")))
					.andExpect(content().string(not(containsString("/realms/pkgb-ui/register"))));

			this.mockMvc.perform(get("/realms/pkgb-ui/login")
							.session(mockSession)
							.param("lang", "tr"))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("<html lang=\"tr\">")))
					.andExpect(content().string(containsString("Giriş yapılan organizasyon: Acme Corp Display")))
					.andExpect(content().string(not(containsString("/realms/pkgb-ui/register"))));
		}
	}

	@Test
	void staticJsScriptsSatisfyPackageBRegressions() throws Exception {
		String passkeysJs = Files.readString(Path.of("src/main/resources/static/js/passkeys.js"), StandardCharsets.UTF_8);
		assertThat(passkeysJs)
				.contains("window.wardenOpenConfirmDialog")
				.doesNotContain("window.openConfirmDialog");

		String adminJs = Files.readString(Path.of("src/main/resources/static/js/admin.js"), StandardCharsets.UTF_8);
		assertThat(adminJs)
				.contains("new CustomEvent('warden:load'")
				.contains("enforceMobileSidebarClosed")
				.doesNotContain("window.htmx.trigger");

		String themeJs = Files.readString(Path.of("src/main/resources/static/js/theme.js"), StandardCharsets.UTF_8);
		assertThat(themeJs)
				.doesNotContain("data-auto-submit");

		String wardenUiJs = Files.readString(Path.of("src/main/resources/static/js/warden-ui.js"), StandardCharsets.UTF_8);
		assertThat(wardenUiJs)
				.contains("syncCsrfMeta")
				.contains("data-locale-switch")
				.contains("[data-auto-submit]");
	}

	private Cookie login(String realm, String username) throws Exception {
		MvcResult res = this.mockMvc.perform(post("/realms/" + realm + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		return res.getResponse().getCookie("SESSION");
	}

}
