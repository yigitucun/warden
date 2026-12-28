package com.yigitucun.warden.security;

import java.nio.charset.StandardCharsets;
import java.util.List;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.credential.application.PasswordPolicyViolationException;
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
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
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
class SecurityHardeningIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "Admin-Correct-Password-123!";
	private static final String ALICE_PASSWORD = "correct-horse-battery-staple";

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
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private User alice;

	@BeforeEach
	void setUp() {
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		userService.unlock(masterRealm.id(), admin.id());
		credentialService.setPassword(masterRealm.id(), admin.id(), ADMIN_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), admin.id(), adminRole.id());

		acmeRealm = realmService.create("acme", "Acme Corp");
		alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		credentialService.setPassword(acmeRealm.id(), alice.id(), ALICE_PASSWORD);
		jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
		jdbcClient.sql("DELETE FROM user_roles").update();
		jdbcClient.sql("DELETE FROM roles").update();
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
	}

	@Test
	void bruteForceLocksAccountAfterMaxFailuresAndUnlocksAfterExpiration() throws Exception {
		realmService.updateSecurityPolicy(acmeRealm.id(), 8, false, false, false, false, true, 3, 300);

		// 2 failed logins do not lock the account yet
		for (int i = 1; i <= 2; i++) {
			mockMvc.perform(post("/realms/acme/login")
							.with(csrf())
							.param("username", "alice")
							.param("password", "wrong-pass-" + i))
					.andExpect(status().is3xxRedirection())
					.andExpect(redirectedUrl("/realms/acme/login?error"))
					.andExpect(unauthenticated());

			User current = userService.getById(acmeRealm.id(), alice.id());
			assertThat(current.failedLoginAttempts()).isEqualTo(i);
			assertThat(current.isLocked()).isFalse();
		}

		// 3rd failed login locks the account and emits LOGIN_LOCKED audit log
		mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", "wrong-pass-3"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?error"))
				.andExpect(unauthenticated());

		User lockedUser = userService.getById(acmeRealm.id(), alice.id());
		assertThat(lockedUser.failedLoginAttempts()).isEqualTo(3);
		assertThat(lockedUser.isLocked()).isTrue();

		List<AuditLog> lockEvents = auditLogService.findPageByRealm(acmeRealm.id(), AuditAction.LOGIN_LOCKED.name(), 0, 10).items();
		assertThat(lockEvents).hasSize(1);
		assertThat(lockEvents.getFirst().targetId()).isEqualTo(alice.id().toString());

		// Correct password is still rejected while account is locked (non-leaking redirect)
		mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", ALICE_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?error"))
				.andExpect(unauthenticated());

		// Login page error message is localized and safe
		mockMvc.perform(get("/realms/acme/login").param("error", ""))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Invalid username or password, or your account is temporarily locked.")));

		// Simulate lockout expiration in the database
		jdbcClient.sql("UPDATE users SET locked_until = NOW() - INTERVAL '5 seconds' WHERE id = :id")
				.param("id", alice.id())
				.update();

		// Login succeeds after lockout expires and resets counter
		mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", ALICE_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/account"))
				.andExpect(authenticated());

		User unlockedAfterSuccess = userService.getById(acmeRealm.id(), alice.id());
		assertThat(unlockedAfterSuccess.failedLoginAttempts()).isZero();
		assertThat(unlockedAfterSuccess.lockedUntil()).isNull();
	}

	@Test
	void adminCanUnlockLockedUserViaHtmxAndAuditLogIsRecorded() throws Exception {
		realmService.updateSecurityPolicy(acmeRealm.id(), 8, false, false, false, false, true, 2, 900);

		for (int i = 0; i < 2; i++) {
			mockMvc.perform(post("/realms/acme/login")
							.with(csrf())
							.param("username", "alice")
							.param("password", "wrong-password"))
					.andExpect(status().is3xxRedirection());
		}
		assertThat(userService.getById(acmeRealm.id(), alice.id()).isLocked()).isTrue();

		Cookie adminSession = loginAsMasterAdmin();

		// User detail page displays Locked badge and Unlock user button
		mockMvc.perform(get("/admin/realms/acme/users/" + alice.id()).cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Locked")))
				.andExpect(content().string(containsString("Unlock user")));

		// Admin unlocks user via htmx
		mockMvc.perform(post("/admin/realms/acme/users/" + alice.id() + "/unlock")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("User account unlocked.")))
				.andExpect(content().string(not(containsString("Unlock user"))));

		User unlocked = userService.getById(acmeRealm.id(), alice.id());
		assertThat(unlocked.failedLoginAttempts()).isZero();
		assertThat(unlocked.lockedUntil()).isNull();

		List<AuditLog> unlockEvents = auditLogService.findPageByRealm(acmeRealm.id(), AuditAction.USER_UNLOCKED.name(), 0, 10).items();
		assertThat(unlockEvents).hasSize(1);
		assertThat(unlockEvents.getFirst().targetId()).isEqualTo(alice.id().toString());
		assertThat(unlockEvents.getFirst().actorUsername()).isEqualTo("admin");

		// Unlocked user can immediately sign in again
		mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", ALICE_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated());
	}

	@Test
	void realmPasswordPolicyIsConfigurableInAdminUiAndEnforcedOnPasswordSet() throws Exception {
		Cookie adminSession = loginAsMasterAdmin();

		// Realm detail page renders Security & Password Policy card
		mockMvc.perform(get("/admin/realms/acme").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Security & Password Policy")));

		// Update realm policy via htmx
		mockMvc.perform(post("/admin/realms/acme/security-policy")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("passwordMinLength", "12")
						.param("passwordRequireUppercase", "true")
						.param("passwordRequireLowercase", "true")
						.param("passwordRequireDigit", "true")
						.param("passwordRequireSpecial", "true")
						.param("bruteForceEnabled", "true")
						.param("maxLoginFailures", "4")
						.param("lockoutDurationSeconds", "600"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Security and password policy updated.")));

		Realm updated = realmService.getByName("acme");
		assertThat(updated.passwordMinLength()).isEqualTo(12);
		assertThat(updated.passwordRequireUppercase()).isTrue();
		assertThat(updated.passwordRequireLowercase()).isTrue();
		assertThat(updated.passwordRequireDigit()).isTrue();
		assertThat(updated.passwordRequireSpecial()).isTrue();
		assertThat(updated.bruteForceEnabled()).isTrue();
		assertThat(updated.maxLoginFailures()).isEqualTo(4);
		assertThat(updated.lockoutDurationSeconds()).isEqualTo(600);

		List<AuditLog> realmUpdates = auditLogService.findPageByRealm(acmeRealm.id(), AuditAction.REALM_UPDATED.name(), 0, 10).items();
		assertThat(realmUpdates).isNotEmpty();

		// Invalid policy bounds return 422
		mockMvc.perform(post("/admin/realms/acme/security-policy")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("passwordMinLength", "4")
						.param("maxLoginFailures", "4")
						.param("lockoutDurationSeconds", "600"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Invalid security policy settings")));

		// Direct service call enforces policy with PasswordPolicyViolationException
		assertThatThrownBy(() -> credentialService.setPassword(acmeRealm.id(), alice.id(), "weakpassword"))
				.isInstanceOf(PasswordPolicyViolationException.class);

		// Admin reset password returns 422 with localized message on policy violation
		mockMvc.perform(post("/admin/realms/acme/users/" + alice.id() + "/password")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("password", "onlylowercase")
						.param("confirmPassword", "onlylowercase"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Password does not meet realm policy")))
				.andExpect(content().string(containsString("an uppercase letter")))
				.andExpect(content().string(containsString("a digit")))
				.andExpect(content().string(containsString("a special character")));

		// Admin create user with weak password returns 422 and does not create orphan user
		mockMvc.perform(post("/admin/realms/acme/users")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("username", "bob")
						.param("email", "bob@acme.test")
						.param("password", "weakpass")
						.param("confirmPassword", "weakpass"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Password does not meet realm policy")));
		assertThat(userService.findByUsername(acmeRealm.id(), "bob")).isEmpty();

		// Compliant password succeeds
		mockMvc.perform(post("/admin/realms/acme/users/" + alice.id() + "/password")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("password", "Str0ng!Pass12")
						.param("confirmPassword", "Str0ng!Pass12"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Password updated.")));
	}

	@Test
	void securityHeadersArePresentOnLoginAndAdminResponses() throws Exception {
		mockMvc.perform(get("/realms/acme/login"))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andExpect(header().string("Content-Security-Policy", containsString("object-src 'none'")))
				.andExpect(header().string("Content-Security-Policy", containsString("frame-ancestors 'none'")))
				.andExpect(header().string("Referrer-Policy", "strict-origin-when-cross-origin"))
				.andExpect(header().string("X-Content-Type-Options", "nosniff"))
				.andExpect(header().string("X-Frame-Options", "DENY"))
				.andExpect(header().string("Permissions-Policy", containsString("geolocation=()")));

		Cookie adminSession = loginAsMasterAdmin();
		mockMvc.perform(get("/admin").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andExpect(header().string("Content-Security-Policy", containsString("object-src 'none'")))
				.andExpect(header().string("Content-Security-Policy", containsString("frame-ancestors 'none'")))
				.andExpect(header().string("Referrer-Policy", "strict-origin-when-cross-origin"))
				.andExpect(header().string("X-Content-Type-Options", "nosniff"))
				.andExpect(header().string("X-Frame-Options", "DENY"))
				.andExpect(header().string("Permissions-Policy", containsString("camera=()")))
				.andExpect(header().string("Cache-Control", containsString("no-store")));

		mockMvc.perform(get("/admin/realms").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", containsString("object-src 'none'")))
				.andExpect(header().string("Content-Security-Policy", containsString("frame-ancestors 'none'")))
				.andExpect(header().string("Referrer-Policy", "strict-origin-when-cross-origin"))
				.andExpect(header().string("X-Content-Type-Options", "nosniff"))
				.andExpect(header().string("Permissions-Policy", containsString("camera=()")))
				.andExpect(header().string("Cache-Control", containsString("no-store")));

		// Static assets are cacheable without Spring Security's no-store override
		mockMvc.perform(get("/css/main.css"))
				.andExpect(status().isOk())
				.andExpect(header().string("Cache-Control", not(containsString("no-store"))))
				.andExpect(header().string("Cache-Control", containsString("max-age=")))
				.andExpect(header().string("Cache-Control", containsString("public")))
				.andExpect(header().string("X-Content-Type-Options", "nosniff"));

		mockMvc.perform(get("/js/theme.js"))
				.andExpect(status().isOk())
				.andExpect(header().string("Cache-Control", not(containsString("no-store"))))
				.andExpect(header().string("Cache-Control", containsString("max-age=")))
				.andExpect(header().string("Cache-Control", containsString("public")))
				.andExpect(header().string("X-Content-Type-Options", "nosniff"));
	}

	@Test
	void turkishSecurityPolicyToastHeaderIsStrictlyAsciiAndValidJson() throws Exception {
		Cookie adminSession = loginAsMasterAdmin();

		MvcResult result = mockMvc.perform(post("/admin/realms/acme/security-policy")
						.cookie(adminSession, new Cookie("WARDEN_LANG", "tr"))
						.with(csrf())
						.header("HX-Request", "true")
						.param("passwordMinLength", "12")
						.param("passwordRequireUppercase", "true")
						.param("passwordRequireLowercase", "true")
						.param("passwordRequireDigit", "true")
						.param("passwordRequireSpecial", "true")
						.param("bruteForceEnabled", "true")
						.param("maxLoginFailures", "4")
						.param("lockoutDurationSeconds", "600"))
				.andExpect(status().isOk())
				.andReturn();

		String hxTrigger = result.getResponse().getHeader("HX-Trigger");
		assertThat(hxTrigger).isNotBlank();
		assertThat(hxTrigger.chars().allMatch(c -> c <= 0x7F)).isTrue();
		assertThat(StandardCharsets.ISO_8859_1.newEncoder().canEncode(hxTrigger)).isTrue();

		JsonNode root = JsonMapper.builder().build().readTree(hxTrigger);
		JsonNode toast = root.get("warden:toast");
		assertThat(toast).isNotNull();
		assertThat(toast.get("category").asString()).isEqualTo("success");
		assertThat(toast.get("title").asString()).isEqualTo("Güvenlik ve şifre politikası güncellendi.");
	}

	private Cookie loginAsMasterAdmin() throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", "admin")
						.param("password", ADMIN_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

}
