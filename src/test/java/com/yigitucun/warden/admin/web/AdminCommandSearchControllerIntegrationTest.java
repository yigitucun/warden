package com.yigitucun.warden.admin.web;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.organization.application.OrganizationService;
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

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class AdminCommandSearchControllerIntegrationTest extends AbstractIntegrationTest {

	private static final String VALID_PASSWORD = "AdminPassword123!";

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private OAuth2ClientService oauth2ClientService;

	@Autowired
	private OrganizationService organizationService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User masterAdmin;

	@BeforeEach
	void setUp() {
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");

		masterAdmin = userService.create(masterRealm.id(), "cmdadmin", "cmdadmin@master.test", "Cmd", "Admin");
		credentialService.setPassword(masterRealm.id(), masterAdmin.id(), VALID_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), masterAdmin.id(), adminRole.id());

		acmeRealm = realmService.create("acme-cmd", "Acme Cmd");
		globexRealm = realmService.create("globex-cmd", "Globex Cmd");

		userService.create(acmeRealm.id(), "alpha-acme", "alpha-acme@acme.test", "Alpha", "Acme");
		userService.create(globexRealm.id(), "alpha-globex", "alpha-globex@globex.test", "Alpha", "Globex");

		OAuth2ClientSettings settings = new OAuth2ClientSettings(
				"Alpha Portal",
				List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
				List.of("https://app.example.test/callback"),
				List.of(),
				List.of("openid", "profile"),
				true,
				false,
				300,
				3600
		);
		oauth2ClientService.create(acmeRealm.id(), "alpha-client-acme", settings);
		oauth2ClientService.create(globexRealm.id(), "alpha-client-globex", settings);

		organizationService.create(acmeRealm.id(), "alpha-org-acme", "Alpha Acme Org");
		organizationService.create(globexRealm.id(), "alpha-org-globex", "Alpha Globex Org");
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
		jdbcClient.sql("DELETE FROM user_roles").update();
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				organizationService.findAllByRealm(realm.id()).forEach(org -> organizationService.delete(realm.id(), org.id()));
				oauth2ClientService.findAllByRealm(realm.id()).forEach(client -> oauth2ClientService.delete(realm.id(), client.id()));
				userService.findAllByRealm(realm.id()).forEach(user -> {
					credentialService.deleteAllForUser(realm.id(), user.id());
					userService.delete(realm.id(), user.id());
				});
				realmService.delete(realm.id());
			}
		}
		if (masterAdmin != null) {
			credentialService.deleteAllForUser(masterRealm.id(), masterAdmin.id());
			userService.findById(masterRealm.id(), masterAdmin.id())
					.ifPresent(u -> userService.delete(masterRealm.id(), u.id()));
		}
	}

	@Test
	void rejectsUnauthenticatedAndNonAdminUsers() throws Exception {
		mockMvc.perform(get("/admin/command/search").param("realm", acmeRealm.name()).param("q", "alpha"))
				.andExpect(status().is3xxRedirection());

		User nonAdmin = userService.create(acmeRealm.id(), "regular", "regular@acme.test", "Reg", "User");
		credentialService.setPassword(acmeRealm.id(), nonAdmin.id(), VALID_PASSWORD);
		Cookie nonAdminCookie = login("acme-cmd", "regular");

		mockMvc.perform(get("/admin/command/search")
						.param("realm", acmeRealm.name())
						.param("q", "alpha")
						.cookie(nonAdminCookie))
				.andExpect(status().isForbidden());
	}

	@Test
	void searchesOnlyActiveRealmAndEscapesWildcards() throws Exception {
		Cookie adminCookie = login("master", "cmdadmin");

		// Active realm results present; cross-realm entities must NEVER leak
		mockMvc.perform(get("/admin/command/search")
						.param("realm", acmeRealm.name())
						.param("q", "alpha")
						.cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("alpha-acme")))
				.andExpect(content().string(containsString("alpha-client-acme")))
				.andExpect(content().string(containsString("Alpha Acme Org")))
				.andExpect(content().string(not(containsString("alpha-globex"))))
				.andExpect(content().string(not(containsString("alpha-client-globex"))))
				.andExpect(content().string(not(containsString("Alpha Globex Org"))));

		// Blank query returns empty partial
		mockMvc.perform(get("/admin/command/search")
						.param("realm", acmeRealm.name())
						.param("q", "   ")
						.cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("alpha-acme"))))
				.andExpect(content().string(not(containsString("alpha-client-acme"))))
				.andExpect(content().string(not(containsString("Alpha Acme Org"))));

		// SQL LIKE wildcards must not match unrelated records
		mockMvc.perform(get("/admin/command/search")
						.param("realm", acmeRealm.name())
						.param("q", "%_%")
						.cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("alpha-acme"))))
				.andExpect(content().string(not(containsString("alpha-client-acme"))))
				.andExpect(content().string(not(containsString("Alpha Acme Org"))));
	}

	private Cookie login(String realmName, String username) throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/" + realmName + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", VALID_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

}
