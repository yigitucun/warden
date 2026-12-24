package com.yigitucun.warden.admin.web;

import java.util.UUID;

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
class AdminUserControllerIntegrationTest extends AbstractIntegrationTest {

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
	private User alice;
	private User globexUser;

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
		alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		credentialService.setPassword(acmeRealm.id(), alice.id(), VALID_PASSWORD);
		globexUser = userService.create(globexRealm.id(), "hank", "hank@globex.test", "Hank", "Scorpio");
		credentialService.setPassword(globexRealm.id(), globexUser.id(), VALID_PASSWORD);
	}

	@AfterEach
	void tearDown() {
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				roleService.findAllByRealm(realm.id())
						.forEach(role -> roleService.delete(realm.id(), role.id()));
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
	void unauthenticatedAccessToUserEndpointsRedirectsToMasterLogin() throws Exception {
		mockMvc.perform(get("/admin/realms/acme/users"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/master/login"));

		mockMvc.perform(get("/admin/realms/acme/users/new"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/master/login"));

		mockMvc.perform(get("/admin/realms/acme/users/" + alice.id()))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/master/login"));
	}

	@Test
	void listUsersShowsOnlyActiveRealmUsersWithDesignTokens() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		mockMvc.perform(get("/admin/realms/acme/users").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<title>Users - Warden Admin</title>")))
				.andExpect(content().string(containsString("Create user")))
				.andExpect(content().string(containsString("alice")))
				.andExpect(content().string(containsString("alice@acme.test")))
				.andExpect(content().string(containsString(alice.id().toString())))
				.andExpect(content().string(containsString("font-mono text-xs")))
				.andExpect(content().string(containsString("tabular-nums")))
				.andExpect(content().string(containsString("hx-headers=")))
				.andExpect(content().string(not(containsString("hank@globex.test"))))
				.andExpect(content().string(not(containsString(globexUser.id().toString()))));

		mockMvc.perform(get("/admin/realms/does-not-exist/users").cookie(sessionCookie))
				.andExpect(status().isNotFound());
	}

	@Test
	void createUserWithInitialPasswordPersistsUserAndCredentialAndEnforcesCsrf() throws Exception {
		Cookie sessionCookie = loginAsAlice();
		String initialPassword = "super-secret-initial-pass";

		mockMvc.perform(get("/admin/realms/acme/users/new").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Create user")))
				.andExpect(content().string(containsString("id=\"create-user-form\"")));

		// Without CSRF -> 403
		mockMvc.perform(post("/admin/realms/acme/users")
						.cookie(sessionCookie)
						.param("username", "bob")
						.param("email", "bob@acme.test")
						.param("password", initialPassword)
						.param("confirmPassword", initialPassword))
				.andExpect(status().isForbidden());

		// Standard POST with initial password -> 302 redirect to user detail
		MvcResult createResult = mockMvc.perform(post("/admin/realms/acme/users")
						.cookie(sessionCookie)
						.with(csrf())
						.param("username", "bob")
						.param("email", "bob@acme.test")
						.param("firstName", "Bob")
						.param("lastName", "Jones")
						.param("password", initialPassword)
						.param("confirmPassword", initialPassword))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		User bob = userService.findByUsername(acmeRealm.id(), "bob").orElseThrow();
		assertThat(createResult.getResponse().getRedirectedUrl())
				.isEqualTo("/admin/realms/acme/users/" + bob.id());
		assertThat(bob.email()).isEqualTo("bob@acme.test");
		assertThat(bob.firstName()).isEqualTo("Bob");
		assertThat(bob.lastName()).isEqualTo("Jones");
		assertThat(credentialService.verifyPassword(acmeRealm.id(), bob.id(), initialPassword)).isTrue();

		// htmx POST without password -> HX-Redirect header
		MvcResult htmxResult = mockMvc.perform(post("/admin/realms/acme/users")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("username", "charlie")
						.param("email", "charlie@acme.test"))
				.andExpect(status().isOk())
				.andReturn();

		User charlie = userService.findByUsername(acmeRealm.id(), "charlie").orElseThrow();
		assertThat(htmxResult.getResponse().getHeader("HX-Redirect"))
				.isEqualTo("/admin/realms/acme/users/" + charlie.id());
		assertThat(credentialService.hasPassword(acmeRealm.id(), charlie.id())).isFalse();
	}

	@Test
	void createUserShowsLocalizedDuplicateAndValidationErrorsWithoutEchoingPassword() throws Exception {
		Cookie sessionCookie = loginAsAlice();
		String submittedSecret = "never-echo-this-secret-123";

		// Duplicate username -> 409 Conflict
		mockMvc.perform(post("/admin/realms/acme/users")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("username", "alice")
						.param("email", "other@acme.test")
						.param("password", submittedSecret)
						.param("confirmPassword", submittedSecret))
				.andExpect(status().isConflict())
				.andExpect(content().string(containsString("id=\"create-user-form\"")))
				.andExpect(content().string(containsString("A user with username \"alice\" already exists in this realm.")))
				.andExpect(content().string(not(containsString(submittedSecret))));

		// Duplicate email -> 409 Conflict
		mockMvc.perform(post("/admin/realms/acme/users")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("username", "alice2")
						.param("email", "ALICE@acme.test")
						.param("password", submittedSecret)
						.param("confirmPassword", submittedSecret))
				.andExpect(status().isConflict())
				.andExpect(content().string(containsString("A user with email \"alice@acme.test\" already exists in this realm.")))
				.andExpect(content().string(not(containsString(submittedSecret))));

		// Invalid username -> 422 Unprocessable Content
		mockMvc.perform(post("/admin/realms/acme/users")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("username", "bad user!")
						.param("password", submittedSecret)
						.param("confirmPassword", submittedSecret))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Username must be 1 to 64 characters")))
				.andExpect(content().string(not(containsString(submittedSecret))));

		// Invalid email -> 422 Unprocessable Content
		mockMvc.perform(post("/admin/realms/acme/users")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("username", "validuser")
						.param("email", "not-an-email"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Email must be a valid email address.")));

		// Short password -> 422 Unprocessable Content, user must not be created
		mockMvc.perform(post("/admin/realms/acme/users")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("username", "shortpass")
						.param("password", "short")
						.param("confirmPassword", "short"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Password must be between 8 and 128 characters.")))
				.andExpect(content().string(not(containsString("value=\"short\""))));
		assertThat(userService.findByUsername(acmeRealm.id(), "shortpass")).isEmpty();

		// Mismatched confirm password -> 422 Unprocessable Content, user must not be created
		mockMvc.perform(post("/admin/realms/acme/users")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("username", "mismatchuser")
						.param("password", submittedSecret)
						.param("confirmPassword", "different-secret-456"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Passwords do not match.")))
				.andExpect(content().string(not(containsString(submittedSecret))))
				.andExpect(content().string(not(containsString("different-secret-456"))));
		assertThat(userService.findByUsername(acmeRealm.id(), "mismatchuser")).isEmpty();
	}

	@Test
	void detailAndProfileUpdateModifyUserAndHandleErrors() throws Exception {
		Cookie sessionCookie = loginAsAlice();
		User bob = userService.create(acmeRealm.id(), "bob", "bob@acme.test", "Bob", "Jones");

		mockMvc.perform(get("/admin/realms/acme/users/" + bob.id()).cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("bob")))
				.andExpect(content().string(containsString(bob.id().toString())))
				.andExpect(content().string(containsString("id=\"edit-user-form\"")))
				.andExpect(content().string(containsString("id=\"user-status-section\"")))
				.andExpect(content().string(containsString("Unverified")));

		mockMvc.perform(get("/admin/realms/acme/users/" + bob.id() + "?tab=security").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"user-password-section\"")))
				.andExpect(content().string(containsString("No password")))
				.andExpect(content().string(containsString("id=\"user-danger-section\"")));

		mockMvc.perform(get("/admin/realms/acme/users/" + bob.id() + "?tab=raw-json").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Copy JSON")))
				.andExpect(content().string(containsString("email_verified")))
				.andExpect(content().string(containsString("mfa_enabled")))
				.andExpect(content().string(not(containsString("passwordHash"))))
				.andExpect(content().string(not(containsString("totpSecret"))));

		mockMvc.perform(get("/admin/realms/acme/users/" + bob.id() + "?tab=history").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("History")));

		mockMvc.perform(get("/admin/realms/acme/users/" + bob.id() + "?tab=connected-accounts").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("No connected accounts")));

		// Unknown user ID -> 404
		mockMvc.perform(get("/admin/realms/acme/users/" + UUID.randomUUID()).cookie(sessionCookie))
				.andExpect(status().isNotFound());

		// Update profile via htmx
		mockMvc.perform(post("/admin/realms/acme/users/" + bob.id())
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("email", "robert@acme.test")
						.param("firstName", "Robert")
						.param("lastName", "Smith"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("User profile updated.")))
				.andExpect(content().string(containsString("robert@acme.test")));

		User updated = userService.getById(acmeRealm.id(), bob.id());
		assertThat(updated.email()).isEqualTo("robert@acme.test");
		assertThat(updated.firstName()).isEqualTo("Robert");
		assertThat(updated.lastName()).isEqualTo("Smith");

		// Duplicate email -> 409 Conflict
		mockMvc.perform(post("/admin/realms/acme/users/" + bob.id())
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("email", "alice@acme.test")
						.param("firstName", "Robert")
						.param("lastName", "Smith"))
				.andExpect(status().isConflict())
				.andExpect(content().string(containsString("A user with email \"alice@acme.test\" already exists in this realm.")));

		// Invalid email -> 422 Unprocessable Content
		mockMvc.perform(post("/admin/realms/acme/users/" + bob.id())
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("email", "invalid-email"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Email must be a valid email address.")));
	}

	@Test
	void enableAndDisableUserWorkForRowAndDetailViews() throws Exception {
		Cookie sessionCookie = loginAsAlice();
		User bob = userService.create(acmeRealm.id(), "bob", "bob@acme.test", "Bob", "Jones");

		// Without CSRF -> 403
		mockMvc.perform(post("/admin/realms/acme/users/" + bob.id() + "/status")
						.cookie(sessionCookie)
						.param("enabled", "false"))
				.andExpect(status().isForbidden());

		// Disable via row htmx swap
		mockMvc.perform(post("/admin/realms/acme/users/" + bob.id() + "/status")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("enabled", "false")
						.param("view", "row"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"user-row-" + bob.id() + "\"")))
				.andExpect(content().string(containsString("Disabled")));

		assertThat(userService.getById(acmeRealm.id(), bob.id()).enabled()).isFalse();

		// Re-enable via detail htmx swap
		mockMvc.perform(post("/admin/realms/acme/users/" + bob.id() + "/status")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("enabled", "true")
						.param("view", "detail"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"user-status-section\"")))
				.andExpect(header().string("HX-Trigger", containsString("User enabled.")))
				.andExpect(content().string(containsString("Enabled")));

		assertThat(userService.getById(acmeRealm.id(), bob.id()).enabled()).isTrue();
	}

	@Test
	void resetPasswordUpdatesCredentialValidatesInputAndNeverEchoesPassword() throws Exception {
		Cookie sessionCookie = loginAsAlice();
		User bob = userService.create(acmeRealm.id(), "bob", "bob@acme.test", "Bob", "Jones");
		credentialService.setPassword(acmeRealm.id(), bob.id(), "old-password-123");
		String newPassword = "brand-new-secret-password";

		// Without CSRF -> 403
		mockMvc.perform(post("/admin/realms/acme/users/" + bob.id() + "/password")
						.cookie(sessionCookie)
						.param("password", newPassword)
						.param("confirmPassword", newPassword))
				.andExpect(status().isForbidden());

		// Mismatch -> 422 and password not echoed
		mockMvc.perform(post("/admin/realms/acme/users/" + bob.id() + "/password")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("password", newPassword)
						.param("confirmPassword", "wrong-confirmation"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Passwords do not match.")))
				.andExpect(content().string(not(containsString(newPassword))))
				.andExpect(content().string(not(containsString("wrong-confirmation"))));

		assertThat(credentialService.verifyPassword(acmeRealm.id(), bob.id(), "old-password-123")).isTrue();

		// Valid reset via htmx -> 200 OK, password updated, never echoed
		mockMvc.perform(post("/admin/realms/acme/users/" + bob.id() + "/password")
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("password", newPassword)
						.param("confirmPassword", newPassword))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"user-password-section\"")))
				.andExpect(header().string("HX-Trigger", containsString("Password updated.")))
				.andExpect(content().string(containsString("Password set")))
				.andExpect(content().string(not(containsString(newPassword))));

		assertThat(credentialService.verifyPassword(acmeRealm.id(), bob.id(), newPassword)).isTrue();
		assertThat(credentialService.verifyPassword(acmeRealm.id(), bob.id(), "old-password-123")).isFalse();
	}

	@Test
	void deleteUserRemovesUserAndCredentialsAndEnforcesCsrf() throws Exception {
		Cookie sessionCookie = loginAsAlice();
		User bob = userService.create(acmeRealm.id(), "bob", "bob@acme.test", "Bob", "Jones");
		credentialService.setPassword(acmeRealm.id(), bob.id(), VALID_PASSWORD);

		// Without CSRF -> 403
		mockMvc.perform(delete("/admin/realms/acme/users/" + bob.id())
						.cookie(sessionCookie))
				.andExpect(status().isForbidden());

		// htmx DELETE -> HX-Redirect
		mockMvc.perform(delete("/admin/realms/acme/users/" + bob.id())
						.cookie(sessionCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Redirect", "/admin/realms/acme/users"));

		assertThat(userService.findById(acmeRealm.id(), bob.id())).isEmpty();
		assertThat(credentialService.hasPassword(acmeRealm.id(), bob.id())).isFalse();
	}

	@Test
	void crossRealmUserAccessUpdateStatusPasswordAndDeleteReturnNotFound() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		// GET detail across realms -> 404
		mockMvc.perform(get("/admin/realms/acme/users/" + globexUser.id())
						.cookie(sessionCookie))
				.andExpect(status().isNotFound());

		// POST profile update across realms -> 404
		mockMvc.perform(post("/admin/realms/acme/users/" + globexUser.id())
						.cookie(sessionCookie)
						.with(csrf())
						.param("email", "hijacked@acme.test")
						.param("firstName", "Hijacked"))
				.andExpect(status().isNotFound());

		// POST status toggle across realms -> 404
		mockMvc.perform(post("/admin/realms/acme/users/" + globexUser.id() + "/status")
						.cookie(sessionCookie)
						.with(csrf())
						.param("enabled", "false"))
				.andExpect(status().isNotFound());

		// POST password reset across realms -> 404
		mockMvc.perform(post("/admin/realms/acme/users/" + globexUser.id() + "/password")
						.cookie(sessionCookie)
						.with(csrf())
						.param("password", "hijacked-password-123")
						.param("confirmPassword", "hijacked-password-123"))
				.andExpect(status().isNotFound());

		// DELETE across realms -> 404
		mockMvc.perform(delete("/admin/realms/acme/users/" + globexUser.id())
						.cookie(sessionCookie)
						.with(csrf()))
				.andExpect(status().isNotFound());

		// POST /delete across realms -> 404
		mockMvc.perform(post("/admin/realms/acme/users/" + globexUser.id() + "/delete")
						.cookie(sessionCookie)
						.with(csrf()))
				.andExpect(status().isNotFound());

		// Verify globexUser is completely untouched
		User untouched = userService.getById(globexRealm.id(), globexUser.id());
		assertThat(untouched.email()).isEqualTo("hank@globex.test");
		assertThat(untouched.firstName()).isEqualTo("Hank");
		assertThat(untouched.enabled()).isTrue();
		assertThat(credentialService.verifyPassword(globexRealm.id(), globexUser.id(), VALID_PASSWORD)).isTrue();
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
