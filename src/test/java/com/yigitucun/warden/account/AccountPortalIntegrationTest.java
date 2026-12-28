package com.yigitucun.warden.account;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.session.domain.UserSession;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class AccountPortalIntegrationTest extends AbstractIntegrationTest {

	private static final String INITIAL_PASSWORD = "InitialPass123!";
	private static final String NEW_PASSWORD = "UpdatedPass456!";

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private UserSessionService userSessionService;

	@Autowired
	private RealmSmtpService realmSmtpService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private JdbcClient jdbcClient;

	@MockitoBean
	private EmailSender emailSender;

	private Realm acmeRealm;
	private Realm globexRealm;
	private User aliceAcme;
	private User bobAcme;
	private User aliceGlobex;

	@BeforeEach
	void setUp() {
		reset(emailSender);
		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");
		realmSmtpService.saveSettings(
				acmeRealm.id(), true, "smtp.acme.test", 587, null, null, "noreply@acme.test", "Acme", true, false);

		aliceAcme = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		aliceAcme = userService.setEmailVerified(acmeRealm.id(), aliceAcme.id(), true);
		credentialService.setPassword(acmeRealm.id(), aliceAcme.id(), INITIAL_PASSWORD);

		bobAcme = userService.create(acmeRealm.id(), "bob", "bob@acme.test", "Bob", "Jones");
		credentialService.setPassword(acmeRealm.id(), bobAcme.id(), INITIAL_PASSWORD);

		aliceGlobex = userService.create(globexRealm.id(), "alice", "alice@globex.test", "Alice", "Globex");
		credentialService.setPassword(globexRealm.id(), aliceGlobex.id(), INITIAL_PASSWORD);

		jdbcClient.sql("DELETE FROM user_action_tokens").update();
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM user_action_tokens").update();
		jdbcClient.sql("DELETE FROM realm_smtp_settings").update();
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
		jdbcClient.sql("DELETE FROM user_roles").update();
		jdbcClient.sql("DELETE FROM roles").update();
		for (Realm realm : realmService.findAll()) {
			userService.findAllByRealm(realm.id()).forEach(user -> {
				credentialService.deleteAllForUser(realm.id(), user.id());
				userService.delete(realm.id(), user.id());
			});
			if (!realm.isMaster()) {
				realmService.delete(realm.id());
			}
		}
	}

	@Test
	void enforcesRealmIsolationAndAuthenticationOnAccountPortal() throws Exception {
		// Unauthenticated request redirects to realm login
		mockMvc.perform(get("/realms/acme/account"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login"));

		// User authenticated in globex receives 403 on acme account portal
		Cookie globexSession = login("globex", "alice", INITIAL_PASSWORD, "GlobexBrowser/1.0");
		mockMvc.perform(get("/realms/acme/account").cookie(globexSession))
				.andExpect(status().isForbidden());
		mockMvc.perform(get("/realms/acme/account/security").cookie(globexSession))
				.andExpect(status().isForbidden());
		mockMvc.perform(get("/realms/acme/account/sessions").cookie(globexSession))
				.andExpect(status().isForbidden());
	}

	@Test
	void updatesOwnProfileTriggersEmailVerificationOnEmailChangeAndRecordsAuditLog() throws Exception {
		realmService.updateSelfServiceSettings(acmeRealm.id(), false, true, true);
		Cookie aliceSession = login("acme", "alice", INITIAL_PASSWORD, "AliceBrowser/1.0");

		// Profile page renders compact identity header + full-width 2x2 form without redundant <dl> summary
		mockMvc.perform(get("/realms/acme/account").cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("alice@acme.test")))
				.andExpect(content().string(containsString("Verified")))
				.andExpect(content().string(containsString("id=\"account-username\"")))
				.andExpect(content().string(containsString("id=\"account-email\"")))
				.andExpect(content().string(containsString("id=\"account-first-name\"")))
				.andExpect(content().string(containsString("id=\"account-last-name\"")))
				.andExpect(content().string(containsString("name=\"_csrf\"")))
				.andExpect(content().string(not(containsString("<dl"))));

		// Update email triggers email_verified = false + verification email + USER_PROFILE_UPDATED audit log
		mockMvc.perform(post("/realms/acme/account/profile")
						.cookie(aliceSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("email", "alice.new@acme.test")
						.param("firstName", "Alicia")
						.param("lastName", "Updated"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Please verify your new email address.")))
				.andExpect(content().string(containsString("Unverified")));

		User updated = userService.getById(acmeRealm.id(), aliceAcme.id());
		assertThat(updated.email()).isEqualTo("alice.new@acme.test");
		assertThat(updated.firstName()).isEqualTo("Alicia");
		assertThat(updated.lastName()).isEqualTo("Updated");
		assertThat(updated.emailVerified()).isFalse();

		verify(emailSender).send(
				eq(acmeRealm.id()),
				eq("alice.new@acme.test"),
				anyString(),
				anyString(),
				anyString()
		);

		List<AuditLog> profileLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.USER_PROFILE_UPDATED.name(), 0, 10)
				.items();
		assertThat(profileLogs).hasSize(1);
		assertThat(profileLogs.getFirst().targetId()).isEqualTo(aliceAcme.id().toString());
	}

	@Test
	void changesPasswordValidatesPolicyAndCurrentPasswordAndRevokesOtherSessions() throws Exception {
		realmService.updateSecurityPolicy(acmeRealm.id(), 10, true, true, true, true, true, 5, 900);
		Cookie currentSession = login("acme", "alice", INITIAL_PASSWORD, "CurrentDevice/1.0");
		Cookie otherSession = login("acme", "alice", INITIAL_PASSWORD, "OtherDevice/2.0");

		// Wrong current password -> 422
		mockMvc.perform(post("/realms/acme/account/password")
						.cookie(currentSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("currentPassword", "WrongPass999!")
						.param("newPassword", NEW_PASSWORD)
						.param("confirmPassword", NEW_PASSWORD))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Current password is incorrect.")));

		// Policy violation -> 422
		mockMvc.perform(post("/realms/acme/account/password")
						.cookie(currentSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("currentPassword", INITIAL_PASSWORD)
						.param("newPassword", "weak")
						.param("confirmPassword", "weak"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Password does not meet realm policy")));

		// Valid password change succeeds, revokes other session, keeps current session, logs audit event
		mockMvc.perform(post("/realms/acme/account/password")
						.cookie(currentSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("currentPassword", INITIAL_PASSWORD)
						.param("newPassword", NEW_PASSWORD)
						.param("confirmPassword", NEW_PASSWORD))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Your password has been changed")));

		// Current session still works and security page renders full-width password card with CSP toggles + footer notice
		mockMvc.perform(get("/realms/acme/account/security").cookie(currentSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"account-current-password\"")))
				.andExpect(content().string(containsString("id=\"account-new-password\"")))
				.andExpect(content().string(containsString("id=\"account-confirm-password\"")))
				.andExpect(content().string(containsString("data-password-toggle=\"account-current-password\"")))
				.andExpect(content().string(containsString("data-password-toggle=\"account-new-password\"")))
				.andExpect(content().string(containsString("data-password-toggle=\"account-confirm-password\"")))
				.andExpect(content().string(containsString("Changing your password signs out all other active sessions.")))
				.andExpect(content().string(containsString("name=\"_csrf\"")));
		mockMvc.perform(get("/realms/acme/account").cookie(otherSession))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());

		assertThat(credentialService.verifyPassword(acmeRealm.id(), aliceAcme.id(), NEW_PASSWORD)).isTrue();
		assertThat(auditLogService.findPageByRealm(acmeRealm.id(), AuditAction.USER_PASSWORD_CHANGED.name(), 0, 10).items())
				.hasSize(1);
	}

	@Test
	void managesOwnActiveSessionsAndBlocksRevokingAnotherUsersSession() throws Exception {
		Cookie aliceSession1 = login("acme", "alice", INITIAL_PASSWORD, "AliceLaptop/1.0");
		Cookie aliceSession2 = login("acme", "alice", INITIAL_PASSWORD, "AlicePhone/2.0");
		Cookie bobSession = login("acme", "bob", INITIAL_PASSWORD, "BobDesktop/1.0");

		UUID bobSessionRecordId = userSessionService.findActiveByUser(acmeRealm.id(), bobAcme.id()).getFirst().id();

		// Sessions page displays Alice's active sessions with Current session badge
		mockMvc.perform(get("/realms/acme/account/sessions").cookie(aliceSession1))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Current session")))
				.andExpect(content().string(containsString("AliceLaptop/1.0")))
				.andExpect(content().string(containsString("AlicePhone/2.0")));

		// Alice cannot revoke Bob's session (ID manipulation blocked)
		mockMvc.perform(post("/realms/acme/account/sessions/" + bobSessionRecordId + "/revoke")
						.cookie(aliceSession1)
						.with(csrf()))
				.andExpect(status().isNotFound());
		assertThat(userSessionService.findActiveByUser(acmeRealm.id(), bobAcme.id())).hasSize(1);

		// Alice signs out all other sessions
		mockMvc.perform(post("/realms/acme/account/sessions/revoke-others")
						.cookie(aliceSession1)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("All other sessions have been signed out.")));

		// Session 1 still works, session 2 is dropped, Bob's session is untouched
		mockMvc.perform(get("/realms/acme/account/sessions").cookie(aliceSession1))
				.andExpect(status().isOk());
		mockMvc.perform(get("/realms/acme/account").cookie(aliceSession2))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());
		mockMvc.perform(get("/realms/acme/account").cookie(bobSession))
				.andExpect(status().isOk());

		List<UserSession> remainingAliceSessions = userSessionService.findActiveByUser(acmeRealm.id(), aliceAcme.id());
		assertThat(remainingAliceSessions).hasSize(1);
		assertThat(remainingAliceSessions.getFirst().userAgent()).isEqualTo("AliceLaptop/1.0");
	}

	@Test
	void profileTabsThemeCardsAndLanguageSwitchCookieWork() throws Exception {
		Cookie aliceSession = login("acme", "alice", INITIAL_PASSWORD, "AliceWorkstation/2.0");

		// General tab renders profile sections + MFA notice banner (no duplicate Password or MFA cards)
		mockMvc.perform(get("/realms/acme/account?tab=general").cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Your Profile")))
				.andExpect(content().string(containsString("Notice!")))
				.andExpect(content().string(containsString("Set up MFA")))
				.andExpect(content().string(containsString("href=\"/realms/acme/account/security\"")))
				.andExpect(content().string(not(containsString("id=\"account-password-form\""))))
				.andExpect(content().string(not(containsString("Google Authenticator or similar"))))
				.andExpect(content().string(containsString("Theme Preferences")))
				.andExpect(content().string(containsString("data-theme-set=\"system\"")))
				.andExpect(content().string(containsString("Language Preference")));

		// Switch language to Turkish via POST -> sets WARDEN_LANG cookie
		MvcResult langResult = mockMvc.perform(post("/realms/acme/account/preferences/language")
						.cookie(aliceSession)
						.with(csrf())
						.param("language", "tr"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/account?tab=general"))
				.andReturn();

		Cookie langCookie = langResult.getResponse().getCookie("WARDEN_LANG");
		assertThat(langCookie).isNotNull();
		assertThat(langCookie.getValue()).isEqualTo("tr");

		// Subsequent request with WARDEN_LANG=tr renders Turkish translations
		mockMvc.perform(get("/realms/acme/account?tab=general").cookie(aliceSession, langCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Profiliniz")))
				.andExpect(content().string(containsString("Tema Tercihleri")))
				.andExpect(content().string(containsString("Dil Tercihi")));

		// Login Sessions tab supports device/IP search filter
		mockMvc.perform(get("/realms/acme/account?tab=sessions&q=Workstation").cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("AliceWorkstation/2.0")));
	}

	@Test
	void showsAdminConsoleLinkOnlyForMasterAdminUsers() throws Exception {
		// Regular non-admin user in acme realm does NOT see Admin Console link
		Cookie aliceSession = login("acme", "alice", INITIAL_PASSWORD, "AliceBrowser/1.0");
		// Non-admin user sees NO header locale switcher, NO header Sign out, and HAS Sign out inside profile body
		String aliceAccountHtml = mockMvc.perform(get("/realms/acme/account").cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("/admin?realm="))))
				.andExpect(content().string(not(containsString("Admin Console"))))
				.andReturn().getResponse().getContentAsString();
		String aliceHeader = aliceAccountHtml.substring(aliceAccountHtml.indexOf("<header"), aliceAccountHtml.indexOf("</header>"));
		assertThat(aliceHeader).doesNotContain("data-locale-switch");
		assertThat(aliceHeader).doesNotContain("/logout");
		assertThat(aliceHeader).doesNotContain("Admin Console");
		String aliceMain = aliceAccountHtml.substring(aliceAccountHtml.indexOf("<main"), aliceAccountHtml.indexOf("</main>"));
		assertThat(aliceMain).contains("action=\"/realms/acme/logout\"");
		assertThat(aliceMain).contains("hx-boost=\"false\"");
		assertThat(aliceMain).contains("id=\"account-language-select\"");

		// Regular non-admin user in master realm does NOT see Admin Console link
		Realm masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		User masterRegular = userService.create(masterRealm.id(), "viewer", "viewer@master.test", "Master", "Viewer");
		credentialService.setPassword(masterRealm.id(), masterRegular.id(), INITIAL_PASSWORD);
		Cookie viewerSession = login("master", "viewer", INITIAL_PASSWORD, "ViewerBrowser/1.0");
		mockMvc.perform(get("/realms/master/account").cookie(viewerSession))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("/admin?realm="))))
				.andExpect(content().string(not(containsString("Admin Console"))));

		// Master realm ADMIN user DOES see Admin Console link (defaults to /admin when no active realm in session)
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User masterAdmin = userService.create(masterRealm.id(), "sysadmin", "sysadmin@master.test", "System", "Admin");
		credentialService.setPassword(masterRealm.id(), masterAdmin.id(), INITIAL_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), masterAdmin.id(), adminRole.id());

		Cookie adminSession = login("master", "sysadmin", INITIAL_PASSWORD, "AdminBrowser/1.0");
		mockMvc.perform(get("/realms/master/account").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("href=\"/admin\"")))
				.andExpect(content().string(containsString("Admin Console")));

		// Visiting /admin/realms/acme/users persists active realm in session; My Account returns to /admin/realms/acme
		mockMvc.perform(get("/admin/realms/acme/users").cookie(adminSession))
				.andExpect(status().isOk());
		mockMvc.perform(get("/realms/master/account").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("href=\"/admin/realms/acme\"")))
				.andExpect(content().string(containsString("Admin Console")));
		mockMvc.perform(get("/admin/realms/acme").cookie(adminSession))
				.andExpect(status().isOk());

		// Deleted/non-existent active realm in session falls back safely to /admin
		Realm tempRealm = realmService.create("temp-return-realm", "Temp Return");
		mockMvc.perform(get("/admin/realms/temp-return-realm/users").cookie(adminSession))
				.andExpect(status().isOk());
		realmService.delete(tempRealm.id());
		mockMvc.perform(get("/realms/master/account").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("href=\"/admin\"")))
				.andExpect(content().string(not(containsString("temp-return-realm"))));
	}

	private Cookie login(String realmName, String username, String password, String userAgent) throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/" + realmName + "/login")
						.with(csrf())
						.header("User-Agent", userAgent)
						.param("username", username)
						.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

}
