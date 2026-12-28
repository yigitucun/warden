package com.yigitucun.warden.admin.web;

import java.util.ArrayList;
import java.util.List;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.role.infrastructure.RoleRepository;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenAssets;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class Batch4OptimizationIntegrationTest extends AbstractIntegrationTest {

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
	private GroupService groupService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private RoleRepository roleRepository;

	@Autowired
	private OAuth2ClientService clientService;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Cookie adminSession;

	@BeforeEach
	void setUp() throws Exception {
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		credentialService.setPassword(masterRealm.id(), admin.id(), VALID_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), admin.id(), adminRole.id());

		acmeRealm = realmService.create("acme", "Acme Corp");
		adminSession = loginAsAdmin();
	}

	@AfterEach
	void tearDown() {
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				clientService.findAllByRealm(realm.id())
						.forEach(client -> clientService.delete(realm.id(), client.id()));
				groupService.findAllByRealm(realm.id())
						.forEach(group -> groupService.delete(realm.id(), group.id()));
				userService.findAllByRealm(realm.id()).forEach(user -> {
					credentialService.deleteAllForUser(realm.id(), user.id());
					userService.delete(realm.id(), user.id());
				});
				roleService.findAllByRealm(realm.id())
						.forEach(role -> roleService.delete(realm.id(), role.id()));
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
	void groupRolesPaginatesAssignedRolesAndSearchesUnassignedCandidates() throws Exception {
		Group engineering = groupService.create(acmeRealm.id(), "engineering", "Engineering team");
		List<Role> roles = new ArrayList<>();
		for (int i = 1; i <= 24; i++) {
			roles.add(roleService.create(acmeRealm.id(), String.format("role-%02d", i), "Role " + i));
		}
		// Assign first 3 roles
		groupService.addRole(acmeRealm.id(), engineering.id(), roles.get(0).id());
		groupService.addRole(acmeRealm.id(), engineering.id(), roles.get(1).id());
		groupService.addRole(acmeRealm.id(), engineering.id(), roles.get(2).id());

		// Paginated assigned roles endpoint
		mockMvc.perform(get("/admin/realms/acme/groups/" + engineering.id() + "/roles")
						.header("HX-Request", "true")
						.param("page", "0")
						.param("size", "2")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("role-01")))
				.andExpect(content().string(containsString("role-02")))
				.andExpect(content().string(not(containsString("role-03"))));

		// Candidate search excludes already assigned and caps at 20
		mockMvc.perform(get("/admin/realms/acme/groups/" + engineering.id() + "/roles/candidates")
						.param("q", "role-")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString(">role-01<"))))
				.andExpect(content().string(containsString("role-04")))
				.andExpect(content().string(containsString("role-23")))
				.andExpect(content().string(not(containsString("role-24"))));
	}

	@Test
	void userGroupsAndRolesSupportPaginationCandidateSearchAndInheritedRoleMerging() throws Exception {
		User alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		Group alpha = groupService.create(acmeRealm.id(), "alpha-team", "Alpha");
		Group beta = groupService.create(acmeRealm.id(), "beta-team", "Beta");
		Group gamma = groupService.create(acmeRealm.id(), "gamma-team", "Gamma");
		groupService.addMember(acmeRealm.id(), alpha.id(), alice.id());
		groupService.addMember(acmeRealm.id(), beta.id(), alice.id());

		Role directRole = roleService.create(acmeRealm.id(), "direct-editor", "Direct role");
		Role inheritedRole = roleService.create(acmeRealm.id(), "group-viewer", "Inherited via group");
		Role unassignedRole = roleService.create(acmeRealm.id(), "unassigned-auditor", "Candidate role");
		roleService.assignRoleToUser(acmeRealm.id(), alice.id(), directRole.id());
		groupService.addRole(acmeRealm.id(), alpha.id(), inheritedRole.id());

		// User groups pagination
		mockMvc.perform(get("/admin/realms/acme/users/" + alice.id() + "/groups")
						.header("HX-Request", "true")
						.param("page", "0")
						.param("size", "1")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("alpha-team")))
				.andExpect(content().string(not(containsString("beta-team"))));

		// User group candidates excludes assigned alpha & beta, includes gamma
		mockMvc.perform(get("/admin/realms/acme/users/" + alice.id() + "/groups/candidates")
						.param("q", "team")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString(gamma.name())))
				.andExpect(content().string(not(containsString("alpha-team"))))
				.andExpect(content().string(not(containsString("beta-team"))));

		// User roles tab preserves inherited role merging and excludes assigned roles from candidates
		mockMvc.perform(get("/admin/realms/acme/users/" + alice.id())
						.param("tab", "roles")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString(directRole.name())))
				.andExpect(content().string(containsString(inheritedRole.name())))
				.andExpect(content().string(containsString("alpha-team")));

		mockMvc.perform(get("/admin/realms/acme/users/" + alice.id() + "/roles/candidates")
						.param("q", "auditor")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString(unassignedRole.name())))
				.andExpect(content().string(not(containsString(directRole.name()))));
	}

	@Test
	void rolesAndClientsListsSupportPaginationAndSearch() throws Exception {
		roleService.create(acmeRealm.id(), "alpha-role", "Alpha role");
		roleService.create(acmeRealm.id(), "beta-role", "Beta role");
		roleService.create(acmeRealm.id(), "gamma-role", "Gamma role");

		mockMvc.perform(get("/admin/realms/acme/roles")
						.param("page", "0")
						.param("size", "2")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("alpha-role")))
				.andExpect(content().string(containsString("beta-role")))
				.andExpect(content().string(not(containsString("gamma-role"))));

		mockMvc.perform(get("/admin/realms/acme/roles")
						.param("q", "gamma")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("gamma-role")))
				.andExpect(content().string(not(containsString("alpha-role"))));

		OAuth2ClientSettings settings = new OAuth2ClientSettings(
				"App",
				List.of(OAuth2ClientService.AUTH_METHOD_NONE),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
				List.of("https://app.example.com/callback"),
				List.of(),
				List.of("openid"),
				true,
				false,
				false,
				900,
				3600
		);
		clientService.create(acmeRealm.id(), "alpha-app", settings);
		clientService.create(acmeRealm.id(), "beta-app", settings);
		clientService.create(acmeRealm.id(), "gamma-app", settings);

		mockMvc.perform(get("/admin/realms/acme/clients")
						.param("page", "0")
						.param("size", "2")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("alpha-app")))
				.andExpect(content().string(containsString("beta-app")))
				.andExpect(content().string(not(containsString("gamma-app"))));

		mockMvc.perform(get("/admin/realms/acme/clients")
						.param("q", "gamma")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("gamma-app")))
				.andExpect(content().string(not(containsString("alpha-app"))));
	}

	@Test
	void loadsJsConditionallyAcrossAdminAndAccountPages() throws Exception {
		// Overview page omits select.min.js script tag, keeps header dropdown-menu/popover/command + warden-ui.js + admin.js
		mockMvc.perform(get("/admin").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<script src=\"" + WardenAssets.url("/js/warden-ui.js") + "\" defer></script>")))
				.andExpect(content().string(containsString("<script src=\"" + WardenAssets.url("/js/admin.js") + "\" defer></script>")))
				.andExpect(content().string(containsString("<script src=\"" + WardenAssets.url("/js/dropdown-menu.min.js") + "\" defer></script>")))
				.andExpect(content().string(containsString("<script src=\"" + WardenAssets.url("/js/popover.min.js") + "\" defer></script>")))
				.andExpect(content().string(containsString("<script src=\"" + WardenAssets.url("/js/command.min.js") + "\" defer></script>")))
				.andExpect(content().string(not(containsString("/js/select.min.js"))));

		// Users list page includes dropdown-menu.min.js but omits select.min.js
		mockMvc.perform(get("/admin/realms/acme/users").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<script src=\"" + WardenAssets.url("/js/dropdown-menu.min.js") + "\" defer></script>")))
				.andExpect(content().string(not(containsString("<script src=\"" + WardenAssets.url("/js/select.min.js") + "\""))));

		// Account page loads warden-ui.js and omits admin.js, select.min.js, dropdown-menu.min.js
		mockMvc.perform(get("/realms/master/account").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<script src=\"" + WardenAssets.url("/js/warden-ui.js") + "\" defer></script>")))
				.andExpect(content().string(not(containsString("/js/admin.js"))))
				.andExpect(content().string(not(containsString("/js/select.min.js"))))
				.andExpect(content().string(not(containsString("/js/dropdown-menu.min.js"))));
	}

	@Test
	void sidebarRealmSwitcherSearchEndpointFiltersAndLimitsRealms() throws Exception {
		realmService.create("search-target-one", "Search Target One");
		realmService.create("other-tenant", "Other Tenant");

		mockMvc.perform(get("/admin/realms/search")
						.param("q", "search-target")
						.param("limit", "20")
						.param("active", "master")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("search-target-one")))
				.andExpect(content().string(not(containsString("other-tenant"))));
	}

	@Test
	void versionedStaticAssetsReturnImmutable365dWhileBrandingCssStays60sMustRevalidate() throws Exception {
		String versionedJsUrl = WardenAssets.url("/js/warden-ui.js");

		mockMvc.perform(get(versionedJsUrl))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, "public, max-age=31536000, immutable"));

		mockMvc.perform(get("/js/warden-ui.js"))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("max-age=31536000")))
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, not(containsString("immutable"))));

		mockMvc.perform(get("/realms/master/branding.css"))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("max-age=60")))
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("must-revalidate")))
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, not(containsString("immutable"))));
	}

	private Cookie loginAsAdmin() throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", "admin")
						.param("password", VALID_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		if (sessionCookie == null) {
			throw new IllegalStateException("Expected SESSION cookie after admin login");
		}
		return sessionCookie;
	}

}
