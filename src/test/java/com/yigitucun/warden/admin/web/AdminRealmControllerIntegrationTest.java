package com.yigitucun.warden.admin.web;

import com.yigitucun.warden.AbstractIntegrationTest;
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
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class AdminRealmControllerIntegrationTest extends AbstractIntegrationTest {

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
	private RoleService roleService;

	@Autowired
	private RoleRepository roleRepository;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;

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
	}

	@AfterEach
	void tearDown() {
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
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
	void unauthenticatedAccessToRealmEndpointsRedirectsToMasterLogin() throws Exception {
		mockMvc.perform(get("/admin/realms"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/master/login"));

		mockMvc.perform(get("/admin/realms/new"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/master/login"));

		mockMvc.perform(get("/admin/realms/acme"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/master/login"));
	}

	@Test
	void listRealmsRendersAllRealmsWithDesignTokensAndMasterProtection() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		mockMvc.perform(get("/admin/realms").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<title>Realms - Warden Admin</title>")))
				.andExpect(content().string(containsString("Create realm")))
				.andExpect(content().string(containsString("Acme Corp")))
				.andExpect(content().string(containsString("Globex Inc")))
				.andExpect(content().string(containsString("font-mono text-xs")))
				.andExpect(content().string(containsString("tabular-nums")))
				.andExpect(content().string(containsString("hx-headers=")))
				.andExpect(content().string(containsString("The master realm is protected and cannot be disabled or deleted.")))
				.andExpect(content().string(containsString("href=\"/admin/realms/acme\"")))
				.andExpect(content().string(containsString("href=\"/admin/realms/globex\"")));
	}

	@Test
	void createRealmFormAndSubmissionPersistRealmAndEnforceCsrf() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		mockMvc.perform(get("/admin/realms/new").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Create realm")))
				.andExpect(content().string(containsString("id=\"create-realm-form\"")));

		// Without CSRF token -> 403
		mockMvc.perform(post("/admin/realms")
						.cookie(sessionCookie)
						.param("name", "initech")
						.param("displayName", "Initech"))
				.andExpect(status().isForbidden());

		// Standard POST -> redirect to detail page
		mockMvc.perform(post("/admin/realms")
						.cookie(sessionCookie)
						.with(csrf())
						.param("name", "initech")
						.param("displayName", "Initech"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/initech"));

		assertThat(realmService.findByName("initech"))
				.isPresent()
				.get()
				.extracting(Realm::displayName, Realm::enabled)
				.containsExactly("Initech", true);

		// htmx POST -> HX-Redirect header
		mockMvc.perform(post("/admin/realms")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("name", "umbrella")
						.param("displayName", "Umbrella Corp"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Redirect", "/admin/realms/umbrella"));

		assertThat(realmService.findByName("umbrella")).isPresent();
	}

	@Test
	void createRealmShowsLocalizedDuplicateAndValidationErrors() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		// Duplicate slug via htmx -> 409 Conflict + form fragment
		mockMvc.perform(post("/admin/realms")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("name", "acme")
						.param("displayName", "Another Acme"))
				.andExpect(status().isConflict())
				.andExpect(content().string(containsString("id=\"create-realm-form\"")))
				.andExpect(content().string(containsString("A realm with slug \"acme\" already exists.")));

		// Invalid slug -> 422 Unprocessable Content
		mockMvc.perform(post("/admin/realms")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("name", "Invalid_Slug!")
						.param("displayName", "Invalid"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Realm slug must contain only lowercase letters, digits, and single hyphens")));

		// Blank display name -> 422 Unprocessable Content
		mockMvc.perform(post("/admin/realms")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("name", "valid-slug")
						.param("displayName", "   "))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Display name is required.")));
	}

	@Test
	void detailAndUpdateRealmModifyDisplayNameAndHandleErrors() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		mockMvc.perform(get("/admin/realms/globex").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Globex Inc")))
				.andExpect(content().string(containsString(globexRealm.id().toString())))
				.andExpect(content().string(containsString("id=\"edit-realm-form\"")))
				.andExpect(content().string(containsString("id=\"realm-status-section\"")))
				.andExpect(content().string(containsString("id=\"realm-danger-section\"")));

		// Unknown realm -> 404
		mockMvc.perform(get("/admin/realms/does-not-exist").cookie(sessionCookie))
				.andExpect(status().isNotFound());

		// Update display name via htmx
		mockMvc.perform(post("/admin/realms/globex")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("displayName", "Globex Corporation"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Realm updated.")))
				.andExpect(content().string(containsString("Globex Corporation")));

		assertThat(realmService.getByName("globex").displayName()).isEqualTo("Globex Corporation");

		// Blank display name -> 422
		mockMvc.perform(post("/admin/realms/globex")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("displayName", " "))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Display name is required.")));
	}

	@Test
	void enableAndDisableRealmWorkForRowAndDetailViews() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		// Without CSRF -> 403
		mockMvc.perform(post("/admin/realms/globex/status")
						.cookie(sessionCookie)
						.param("enabled", "false"))
				.andExpect(status().isForbidden());

		// Disable via row htmx swap
		mockMvc.perform(post("/admin/realms/globex/status")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("enabled", "false")
						.param("view", "row"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"realm-row-" + globexRealm.id() + "\"")))
				.andExpect(content().string(containsString("Disabled")));

		assertThat(realmService.getByName("globex").enabled()).isFalse();

		// Re-enable via detail htmx swap
		mockMvc.perform(post("/admin/realms/globex/status")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("enabled", "true")
						.param("view", "detail"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"realm-status-section\"")))
				.andExpect(header().string("HX-Trigger", containsString("Realm enabled.")))
				.andExpect(content().string(containsString("Enabled")));

		assertThat(realmService.getByName("globex").enabled()).isTrue();
	}

	@Test
	void deleteRealmRemovesEmptyRealmRejectsRealmWithResourcesAndEnforcesCsrf() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		// Without CSRF -> 403
		mockMvc.perform(delete("/admin/realms/globex")
						.cookie(sessionCookie))
				.andExpect(status().isForbidden());

		// Realm with existing user (acme) -> 409 Conflict + localized message
		mockMvc.perform(delete("/admin/realms/acme")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isConflict())
				.andExpect(content().string(containsString("Cannot delete realm while it still contains users, clients, or signing keys.")));

		assertThat(realmService.findByName("acme")).isPresent();

		// Empty realm (globex) via htmx DELETE -> HX-Redirect
		mockMvc.perform(delete("/admin/realms/globex")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Redirect", "/admin/realms"));

		assertThat(realmService.findByName("globex")).isEmpty();
	}

	@Test
	void masterRealmCannotBeDisabledOrDeletedInUiOrServer() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		// UI shows master protection and disabled buttons
		mockMvc.perform(get("/admin/realms/master").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("The master realm is protected and cannot be disabled or deleted.")))
				.andExpect(content().string(containsString("disabled")));

		// Server-side disable attempt -> 409 Conflict
		mockMvc.perform(post("/admin/realms/master/status")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("enabled", "false")
						.param("view", "detail"))
				.andExpect(status().isConflict())
				.andExpect(content().string(containsString("The master realm cannot be disabled or deleted.")));

		assertThat(realmService.getByName(Realm.MASTER_NAME).enabled()).isTrue();

		// Server-side delete attempt -> 409 Conflict
		mockMvc.perform(delete("/admin/realms/master")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isConflict())
				.andExpect(content().string(containsString("The master realm cannot be disabled or deleted.")));

		assertThat(realmService.findByName(Realm.MASTER_NAME)).isPresent();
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

}
