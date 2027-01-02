package com.yigitucun.warden.mfa;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TotpService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.session.application.UserSessionService;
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
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class TotpMfaIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "Admin-Correct-Password-123!";
	private static final String USER_PASSWORD = "User-Correct-Password-123!";
	private static final Pattern BASE32_SECRET_PATTERN =
			Pattern.compile("data-copy-value=\"([A-Z2-7]{32})\"");
	private static final Pattern RECOVERY_CODE_PATTERN =
			Pattern.compile("<code class=\"font-mono text-xs text-foreground select-all\">([A-Z2-9]{4}-[A-Z2-9]{4})</code>");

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
	private TotpService totpService;

	@Autowired
	private TotpMfaService totpMfaService;

	@Autowired
	private UserSessionService userSessionService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;
	private User bob;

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
		globexRealm = realmService.create("globex", "Globex Inc");

		alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		credentialService.setPassword(acmeRealm.id(), alice.id(), USER_PASSWORD);

		bob = userService.create(acmeRealm.id(), "bob", "bob@acme.test", "Bob", "Jones");
		credentialService.setPassword(acmeRealm.id(), bob.id(), USER_PASSWORD);

		jdbcClient.sql("DELETE FROM user_recovery_codes").update();
		jdbcClient.sql("DELETE FROM user_totp_credentials").update();
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM user_recovery_codes").update();
		jdbcClient.sql("DELETE FROM user_totp_credentials").update();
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
	void enrollsTotpEncryptsSecretInDbProtectsAgainstReplayAndSupportsTwoStepLoginAndRecoveryCodes() throws Exception {
		Cookie aliceSession = loginWithoutMfa("acme", "alice", USER_PASSWORD);

		// 1. Begin TOTP setup in Account Portal
		MvcResult setupResult = mockMvc.perform(post("/realms/acme/account/mfa/setup")
						.cookie(aliceSession)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data:image/svg+xml;base64,")))
				.andExpect(content().string(containsString("Manual setup key")))
				.andExpect(content().string(containsString("action=\"/realms/acme/account/mfa/confirm\"")))
				.andExpect(content().string(containsString("formaction=\"/realms/acme/account/mfa/cancel\"")))
				.andExpect(content().string(containsString("name=\"_csrf\"")))
				.andReturn();

		String setupHtml = setupResult.getResponse().getContentAsString();
		String base32Secret = extractBase32Secret(setupHtml);

		// Secret is AES-256-GCM encrypted in DB, and enabled is FALSE until confirmed
		String storedEncrypted = jdbcClient.sql(
						"SELECT encrypted_secret FROM user_totp_credentials WHERE user_id = :userId")
				.param("userId", alice.id())
				.query(String.class)
				.single();
		assertThat(storedEncrypted).startsWith("v2:k1:").doesNotContain(base32Secret);
		assertThat(totpMfaService.isMfaEnabled(acmeRealm.id(), alice.id())).isFalse();

		// Invalid confirmation code returns 422 and keeps MFA disabled
		mockMvc.perform(post("/realms/acme/account/mfa/confirm")
						.cookie(aliceSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("code", "000000"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Invalid 6-digit verification code")));
		assertThat(totpMfaService.isMfaEnabled(acmeRealm.id(), alice.id())).isFalse();

		// Valid TOTP confirmation activates MFA and shows 10 one-time recovery codes
		String enrollOtp = totpService.generateCurrentCode(base32Secret, Instant.now());
		MvcResult confirmResult = mockMvc.perform(post("/realms/acme/account/mfa/confirm")
						.cookie(aliceSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("code", enrollOtp))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Two-factor authentication enabled.")))
				.andExpect(content().string(containsString("Save your recovery codes now")))
				.andReturn();

		List<String> recoveryCodes = extractRecoveryCodes(confirmResult.getResponse().getContentAsString());
		assertThat(recoveryCodes).hasSize(TotpMfaService.RECOVERY_CODE_COUNT);
		assertThat(totpMfaService.isMfaEnabled(acmeRealm.id(), alice.id())).isTrue();

		// Recovery codes in DB are SHA-256 hashes, never plaintext
		List<String> storedCodeHashes = jdbcClient.sql(
						"SELECT code_hash FROM user_recovery_codes WHERE user_id = :userId")
				.param("userId", alice.id())
				.query(String.class)
				.list();
		assertThat(storedCodeHashes)
				.hasSize(TotpMfaService.RECOVERY_CODE_COUNT)
				.allMatch(hash -> hash.matches("^[0-9a-f]{64}$"))
				.doesNotContainAnyElementsOf(recoveryCodes);

		// Audit log MFA_ENABLED recorded without leaking secret or recovery codes
		List<AuditLog> enabledLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.MFA_ENABLED.name(), 0, 10)
				.items();
		assertThat(enabledLogs).hasSize(1);
		assertThat(String.valueOf(enabledLogs.getFirst().details()))
				.doesNotContain(base32Secret)
				.doesNotContain(recoveryCodes.getFirst());

		// Refreshing /account/security never shows plaintext recovery codes again
		mockMvc.perform(get("/realms/acme/account/security").cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Unused recovery codes remaining: 10")))
				.andExpect(content().string(not(containsString(recoveryCodes.getFirst()))));

		// Sign out to test 2-step login challenge
		mockMvc.perform(post("/realms/acme/logout").cookie(aliceSession).with(csrf()))
				.andExpect(status().is3xxRedirection());
		jdbcClient.sql("DELETE FROM audit_logs").update();

		// 2. Step 1 (password) puts session into PENDING_MFA without full authentication or user_sessions record
		MvcResult step1Result = mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login/mfa"))
				.andExpect(unauthenticated())
				.andReturn();

		Cookie pendingCookie = step1Result.getResponse().getCookie("SESSION");
		assertThat(pendingCookie).isNotNull();
		assertThat(userSessionService.findActiveByUser(acmeRealm.id(), alice.id())).isEmpty();
		assertThat(auditLogService.findPageByRealm(acmeRealm.id(), AuditAction.LOGIN_SUCCESS.name(), 0, 10).items())
				.isEmpty();

		// MFA challenge page renders Basecoat 3+3 input-otp and recovery code toggle without inline scripts
		mockMvc.perform(get("/realms/acme/login/mfa").cookie(pendingCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("class=\"input-otp\"")))
				.andExpect(content().string(containsString("/js/input-otp.min.js")))
				.andExpect(content().string(containsString("/js/mfa-login.js")))
				.andExpect(content().string(containsString("data-mfa-mode-toggle")))
				.andExpect(content().string(containsString("Use a recovery code")))
				.andExpect(content().string(containsString("XXXX-XXXX")))
				.andExpect(content().string(not(containsString("onclick="))));

		// Cannot bypass MFA challenge to access protected pages
		mockMvc.perform(get("/realms/acme/account").cookie(pendingCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login"));

		// Cross-realm MFA challenge URL rejects pending session
		mockMvc.perform(get("/realms/globex/login/mfa").cookie(pendingCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/globex/login"));

		// Replaying the enrollment time-step OTP is rejected (replay attack protection!)
		String sameWindowOtp = totpService.generateCurrentCode(base32Secret, Instant.now());
		if (sameWindowOtp.equals(enrollOtp)) {
			mockMvc.perform(post("/realms/acme/login/mfa")
							.cookie(pendingCookie)
							.with(csrf())
							.param("code", sameWindowOtp))
					.andExpect(status().is3xxRedirection())
					.andExpect(redirectedUrl("/realms/acme/login/mfa?error"))
					.andExpect(unauthenticated());
			assertThat(auditLogService.findPageByRealm(
					acmeRealm.id(), AuditAction.MFA_CHALLENGE_FAILURE.name(), 0, 10).items()).hasSize(1);
		}

		// Simulate moving to next 30s time window by shifting last_used_time_step back by 1
		jdbcClient.sql("UPDATE user_totp_credentials SET last_used_time_step = last_used_time_step - 1 WHERE user_id = :id")
				.param("id", alice.id())
				.update();

		String freshOtp = totpService.generateCurrentCode(base32Secret, Instant.now());
		MvcResult mfaSuccessResult = mockMvc.perform(post("/realms/acme/login/mfa")
						.cookie(pendingCookie)
						.with(csrf())
						.param("code", freshOtp))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/account?continue"))
				.andExpect(authenticated())
				.andReturn();

		Cookie fullSessionCookie = mfaSuccessResult.getResponse().getCookie("SESSION");
		assertThat(fullSessionCookie).isNotNull();
		assertThat(fullSessionCookie.getValue()).isNotEqualTo(pendingCookie.getValue());
		assertThat(userSessionService.findActiveByUser(acmeRealm.id(), alice.id())).hasSize(1);
		assertThat(auditLogService.findPageByRealm(
				acmeRealm.id(), AuditAction.MFA_CHALLENGE_SUCCESS.name(), 0, 10).items()).hasSize(1);
		assertThat(auditLogService.findPageByRealm(
				acmeRealm.id(), AuditAction.LOGIN_SUCCESS.name(), 0, 10).items()).hasSize(1);

		mockMvc.perform(get("/realms/acme/account").cookie(fullSessionCookie))
				.andExpect(status().isOk());

		// 3. Recovery code single-use login
		mockMvc.perform(post("/realms/acme/logout").cookie(fullSessionCookie).with(csrf()))
				.andExpect(status().is3xxRedirection());

		Cookie pendingCookie2 = mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(redirectedUrl("/realms/acme/login/mfa"))
				.andReturn()
				.getResponse()
				.getCookie("SESSION");

		String firstRecoveryCode = recoveryCodes.getFirst();
		Cookie recoverySessionCookie = mockMvc.perform(post("/realms/acme/login/mfa")
						.cookie(pendingCookie2)
						.with(csrf())
						.param("code", firstRecoveryCode))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/account"))
				.andExpect(authenticated())
				.andReturn()
				.getResponse()
				.getCookie("SESSION");

		assertThat(totpMfaService.countUnusedRecoveryCodes(acmeRealm.id(), alice.id()))
				.isEqualTo(TotpMfaService.RECOVERY_CODE_COUNT - 1);
		assertThat(auditLogService.findPageByRealm(
				acmeRealm.id(), AuditAction.MFA_RECOVERY_CODE_USED.name(), 0, 10).items()).hasSize(1);

		// Replaying the used recovery code fails
		mockMvc.perform(post("/realms/acme/logout").cookie(recoverySessionCookie).with(csrf()))
				.andExpect(status().is3xxRedirection());
		Cookie pendingCookie3 = mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(redirectedUrl("/realms/acme/login/mfa"))
				.andReturn()
				.getResponse()
				.getCookie("SESSION");

		mockMvc.perform(post("/realms/acme/login/mfa")
						.cookie(pendingCookie3)
						.with(csrf())
						.param("code", firstRecoveryCode))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login/mfa?error"))
				.andExpect(unauthenticated());
	}

	@Test
	void enforcesRealmMandatoryMfaBruteForceOnMfaFailuresAndAdminMfaReset() throws Exception {
		Cookie adminCookie = loginWithoutMfa("master", "admin", ADMIN_PASSWORD);

		// Admin enables mfaRequired = true and maxLoginFailures = 2 on acme
		mockMvc.perform(post("/admin/realms/acme/security-policy")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("passwordMinLength", "8")
						.param("bruteForceEnabled", "true")
						.param("maxLoginFailures", "2")
						.param("lockoutDurationSeconds", "600")
						.param("mfaRequired", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Security and password policy updated.")));
		assertThat(realmService.getByName("acme").mfaRequired()).isTrue();

		// Bob (without MFA) logs in -> redirected to mandatory MFA setup on /account/security?mfaRequired
		MvcResult bobLogin = mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "bob")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/account/security?mfaRequired"))
				.andReturn();
		Cookie bobCookie = bobLogin.getResponse().getCookie("SESSION");
		assertThat(bobCookie).isNotNull();

		// Accessing other protected endpoints is redirected to mandatory MFA setup
		mockMvc.perform(get("/").cookie(bobCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/account/security?mfaRequired"));
		mockMvc.perform(get("/realms/acme/account").cookie(bobCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/account/security?mfaRequired"));

		// Security page renders mandatory MFA banner
		mockMvc.perform(get("/realms/acme/account/security").cookie(bobCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Two-factor authentication required")));

		// Bob completes MFA setup
		String setupHtml = mockMvc.perform(post("/realms/acme/account/mfa/setup")
						.cookie(bobCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andReturn()
				.getResponse()
				.getContentAsString();
		String bobSecret = extractBase32Secret(setupHtml);
		String bobOtp = totpService.generateCurrentCode(bobSecret, Instant.now());

		mockMvc.perform(post("/realms/acme/account/mfa/confirm")
						.cookie(bobCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("code", bobOtp))
				.andExpect(status().isOk());

		// Now Bob can freely access / and /realms/acme/account
		mockMvc.perform(get("/").cookie(bobCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/account"));
		mockMvc.perform(get("/realms/acme/account").cookie(bobCookie)).andExpect(status().isOk());

		// Brute-force lockout on repeated MFA challenge failures
		mockMvc.perform(post("/realms/acme/logout").cookie(bobCookie).with(csrf()))
				.andExpect(status().is3xxRedirection());
		Cookie bobPending = mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "bob")
						.param("password", USER_PASSWORD))
				.andExpect(redirectedUrl("/realms/acme/login/mfa"))
				.andReturn()
				.getResponse()
				.getCookie("SESSION");

		mockMvc.perform(post("/realms/acme/login/mfa")
						.cookie(bobPending)
						.with(csrf())
						.param("code", "111111"))
				.andExpect(redirectedUrl("/realms/acme/login/mfa?error"));
		mockMvc.perform(post("/realms/acme/login/mfa")
						.cookie(bobPending)
						.with(csrf())
						.param("code", "222222"))
				.andExpect(redirectedUrl("/realms/acme/login?error"));

		assertThat(userService.getById(acmeRealm.id(), bob.id()).isLocked()).isTrue();
		userService.unlock(acmeRealm.id(), bob.id());

		// Admin User Detail Security tab shows MFA enabled badge and allows Reset MFA with MFA_RESET_BY_ADMIN audit log
		mockMvc.perform(get("/admin/realms/acme/users/" + bob.id() + "?tab=security").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("MFA enabled")))
				.andExpect(content().string(containsString("Reset MFA")));

		mockMvc.perform(post("/admin/realms/acme/users/" + bob.id() + "/mfa/reset")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Two-factor authentication reset for user.")))
				.andExpect(content().string(containsString("Not configured")));

		assertThat(totpMfaService.isMfaEnabled(acmeRealm.id(), bob.id())).isFalse();
		assertThat(totpMfaService.countUnusedRecoveryCodes(acmeRealm.id(), bob.id())).isZero();
		assertThat(auditLogService.findPageByRealm(
				acmeRealm.id(), AuditAction.MFA_RESET_BY_ADMIN.name(), 0, 10).items()).hasSize(1);
	}

	@Test
	void userCanDisableOwnMfaOnlyAfterCurrentPasswordVerification() throws Exception {
		Cookie aliceCookie = loginWithoutMfa("acme", "alice", USER_PASSWORD);
		String setupHtml = mockMvc.perform(post("/realms/acme/account/mfa/setup")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andReturn()
				.getResponse()
				.getContentAsString();
		String secret = extractBase32Secret(setupHtml);
		mockMvc.perform(post("/realms/acme/account/mfa/confirm")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("code", totpService.generateCurrentCode(secret, Instant.now())))
				.andExpect(status().isOk());

		// Wrong password rejected with 422
		mockMvc.perform(post("/realms/acme/account/mfa/disable")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("currentPassword", "WrongPass999!"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Current password is incorrect.")));
		assertThat(totpMfaService.isMfaEnabled(acmeRealm.id(), alice.id())).isTrue();

		// Valid password disables MFA and records MFA_DISABLED
		mockMvc.perform(post("/realms/acme/account/mfa/disable")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("currentPassword", USER_PASSWORD))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Two-factor authentication disabled.")));

		assertThat(totpMfaService.isMfaEnabled(acmeRealm.id(), alice.id())).isFalse();
		assertThat(auditLogService.findPageByRealm(
				acmeRealm.id(), AuditAction.MFA_DISABLED.name(), 0, 10).items()).hasSize(1);
	}

	@Test
	void userCanRegenerateRecoveryCodesWithDownloadButtonAndPasswordAndPolicyGuards() throws Exception {
		Cookie aliceCookie = loginWithoutMfa("acme", "alice", USER_PASSWORD);
		String setupHtml = mockMvc.perform(post("/realms/acme/account/mfa/setup")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andReturn()
				.getResponse()
				.getContentAsString();
		String secret = extractBase32Secret(setupHtml);
		MvcResult confirmResult = mockMvc.perform(post("/realms/acme/account/mfa/confirm")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("code", totpService.generateCurrentCode(secret, Instant.now())))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data-download-value=")))
				.andExpect(content().string(containsString("data-download-filename=\"warden-acme-recovery-codes.txt\"")))
				.andReturn();
		List<String> oldCodes = extractRecoveryCodes(confirmResult.getResponse().getContentAsString());
		assertThat(oldCodes).hasSize(TotpMfaService.RECOVERY_CODE_COUNT);

		// Wrong password is rejected with 422 and keeps old codes intact
		mockMvc.perform(post("/realms/acme/account/mfa/recovery-codes/regenerate")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("currentPassword", "WrongPass999!"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Current password is incorrect.")));
		assertThat(totpMfaService.countUnusedRecoveryCodes(acmeRealm.id(), alice.id()))
				.isEqualTo(TotpMfaService.RECOVERY_CODE_COUNT);

		// Valid password regenerates 10 new codes, renders download button, and audits without raw codes
		MvcResult regenResult = mockMvc.perform(post("/realms/acme/account/mfa/recovery-codes/regenerate")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("currentPassword", USER_PASSWORD))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data-download-value=")))
				.andExpect(content().string(containsString("data-download-filename=\"warden-acme-recovery-codes.txt\"")))
				.andReturn();
		List<String> newCodes = extractRecoveryCodes(regenResult.getResponse().getContentAsString());
		assertThat(newCodes)
				.hasSize(TotpMfaService.RECOVERY_CODE_COUNT)
				.doesNotContainAnyElementsOf(oldCodes);

		List<AuditLog> regenLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.MFA_RECOVERY_CODES_REGENERATED.name(), 0, 10)
				.items();
		assertThat(regenLogs).hasSize(1);
		String regenDetails = String.valueOf(regenLogs.getFirst().details());
		assertThat(regenDetails)
				.doesNotContain(oldCodes.getFirst())
				.doesNotContain(newCodes.getFirst());

		// Old code is rejected during MFA login; new code is accepted
		mockMvc.perform(post("/realms/acme/logout").cookie(aliceCookie).with(csrf()))
				.andExpect(status().is3xxRedirection());
		Cookie pendingSession = mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(redirectedUrl("/realms/acme/login/mfa"))
				.andReturn()
				.getResponse()
				.getCookie("SESSION");
		mockMvc.perform(post("/realms/acme/login/mfa")
						.cookie(pendingSession)
						.with(csrf())
						.param("code", oldCodes.getFirst()))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login/mfa?error"))
				.andExpect(unauthenticated());
		Cookie newCodeSession = mockMvc.perform(post("/realms/acme/login/mfa")
						.cookie(pendingSession)
						.with(csrf())
						.param("code", newCodes.getFirst()))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/account"))
				.andExpect(authenticated())
				.andReturn()
				.getResponse()
				.getCookie("SESSION");
		assertThat(newCodeSession).isNotNull();

		// When recoveryCodesEnabled=false, endpoint returns 422 and security page hides regenerate form
		realmService.updateMfaSettings(
				acmeRealm.id(), true, false, false, false, 30, acmeRealm.mfaPolicy());
		mockMvc.perform(post("/realms/acme/account/mfa/recovery-codes/regenerate")
						.cookie(newCodeSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("currentPassword", USER_PASSWORD))
				.andExpect(status().isUnprocessableContent());
		mockMvc.perform(get("/realms/acme/account/security").cookie(newCodeSession))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("/account/mfa/recovery-codes/regenerate"))));
	}

	@Test
	void passwordlessUserCanRegenerateRecoveryCodesWithoutCurrentPassword() throws Exception {
		Cookie bobCookie = loginWithoutMfa("acme", "bob", USER_PASSWORD);
		String setupHtml = mockMvc.perform(post("/realms/acme/account/mfa/setup")
						.cookie(bobCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andReturn()
				.getResponse()
				.getContentAsString();
		String secret = extractBase32Secret(setupHtml);
		MvcResult confirmResult = mockMvc.perform(post("/realms/acme/account/mfa/confirm")
						.cookie(bobCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("code", totpService.generateCurrentCode(secret, Instant.now())))
				.andExpect(status().isOk())
				.andReturn();
		List<String> oldCodes = extractRecoveryCodes(confirmResult.getResponse().getContentAsString());

		// Remove password credential so Bob is passwordless
		credentialService.deleteAllForUser(acmeRealm.id(), bob.id());

		mockMvc.perform(get("/realms/acme/account/security").cookie(bobCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("id=\"mfa-regenerate-password\""))));

		MvcResult regenResult = mockMvc.perform(post("/realms/acme/account/mfa/recovery-codes/regenerate")
						.cookie(bobCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andReturn();
		List<String> newCodes = extractRecoveryCodes(regenResult.getResponse().getContentAsString());
		assertThat(newCodes)
				.hasSize(TotpMfaService.RECOVERY_CODE_COUNT)
				.doesNotContainAnyElementsOf(oldCodes);
		assertThat(auditLogService.findPageByRealm(
				acmeRealm.id(), AuditAction.MFA_RECOVERY_CODES_REGENERATED.name(), 0, 10).items()).hasSize(1);
	}

	private Cookie loginWithoutMfa(String realmName, String username, String password) throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/" + realmName + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();
		Cookie cookie = result.getResponse().getCookie("SESSION");
		assertThat(cookie).isNotNull();
		return cookie;
	}

	private static String extractBase32Secret(String html) {
		Matcher matcher = BASE32_SECRET_PATTERN.matcher(html);
		assertThat(matcher.find()).as("Expected Base32 secret in setup HTML").isTrue();
		return matcher.group(1);
	}

	private static List<String> extractRecoveryCodes(String html) {
		Matcher matcher = RECOVERY_CODE_PATTERN.matcher(html);
		List<String> codes = new ArrayList<>();
		while (matcher.find()) {
			codes.add(matcher.group(1));
		}
		return codes;
	}

}
