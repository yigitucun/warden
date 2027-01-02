package com.yigitucun.warden.mfa;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TotpService;
import com.yigitucun.warden.mfa.domain.EmailMfaChallenge;
import com.yigitucun.warden.mfa.infrastructure.EmailMfaChallengeRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.MfaPolicy;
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
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class EmailMfaIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "Admin-Correct-Password-123!";
	private static final String USER_PASSWORD = "User-Correct-Password-123!";
	private static final Pattern OTP_6_PATTERN = Pattern.compile("\\b([0-9]{6})\\b");
	private static final Pattern OTP_8_PATTERN = Pattern.compile("\\b([0-9]{8})\\b");
	private static final Pattern BASE32_SECRET_PATTERN =
			Pattern.compile("data-copy-value=\"([A-Z2-7]{32})\"");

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
	private OAuth2ClientService clientService;

	@Autowired
	private RealmSmtpService realmSmtpService;

	@Autowired
	private EmailMfaService emailMfaService;

	@Autowired
	private EmailMfaChallengeRepository challengeRepository;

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

	@MockitoBean
	private EmailSender emailSender;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;
	private User bob;

	@BeforeEach
	void setUp() {
		reset(emailSender);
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
		alice = userService.setEmailVerified(acmeRealm.id(), alice.id(), true);
		credentialService.setPassword(acmeRealm.id(), alice.id(), USER_PASSWORD);

		bob = userService.create(acmeRealm.id(), "bob", "bob@acme.test", "Bob", "Jones");
		credentialService.setPassword(acmeRealm.id(), bob.id(), USER_PASSWORD);

		jdbcClient.sql("DELETE FROM email_mfa_challenges").update();
		jdbcClient.sql("DELETE FROM user_recovery_codes").update();
		jdbcClient.sql("DELETE FROM user_totp_credentials").update();
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM user_passkeys").update();
		jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		jdbcClient.sql("DELETE FROM email_mfa_challenges").update();
		jdbcClient.sql("DELETE FROM user_recovery_codes").update();
		jdbcClient.sql("DELETE FROM user_totp_credentials").update();
		jdbcClient.sql("DELETE FROM user_invitation_roles").update();
		jdbcClient.sql("DELETE FROM user_invitations").update();
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
		jdbcClient.sql("DELETE FROM user_roles").update();
		jdbcClient.sql("DELETE FROM roles").update();
		jdbcClient.sql("DELETE FROM credentials").update();
		jdbcClient.sql("DELETE FROM oauth2_clients").update();
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				userService.findAllByRealm(realm.id()).forEach(user -> {
					userService.delete(realm.id(), user.id());
				});
				realmService.delete(realm.id());
			}
		}
		userService.findAllByRealm(masterRealm.id()).forEach(user -> {
			userService.delete(masterRealm.id(), user.id());
		});
		realmService.updateEmailMfaConfig(
				masterRealm.id(),
				false,
				Realm.DEFAULT_EMAIL_MFA_CODE_LENGTH,
				Realm.DEFAULT_EMAIL_MFA_CODE_LIFETIME_MINUTES
		);
		realmService.updateMfaPolicy(masterRealm.id(), MfaPolicy.NEVER);
	}

	@Test
	void adminEmailMfaConfigRequiresProviderAndSelfLockoutGuardProtectsMasterAdmin() throws Exception {
		Cookie adminCookie = loginWithoutMfa("master", "admin", ADMIN_PASSWORD);

		// 1. Reject enabling Email MFA while realm email provider is disabled
		String rejectedHtml = mockMvc.perform(post("/admin/realms/acme/mfa/email")
						.cookie(adminCookie)
						.with(csrf())
						.param("emailMfaEnabled", "true")
						.param("emailMfaCodeLength", "8")
						.param("emailMfaCodeLifetimeMinutes", "10"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("/admin/realms/acme/email")))
				.andReturn()
				.getResponse()
				.getContentAsString();
		// Header badge must reflect persisted Disabled state, while submitted inputs stay preserved for resubmission
		assertThat(rejectedHtml)
				.contains("data-status=\"neutral\"")
				.contains(">Disabled<")
				.doesNotContain("data-status=\"success\"")
				.contains("value=\"8\"")
				.contains("value=\"10\"");
		assertThat(rejectedHtml).containsPattern("id=\"email-mfa-enabled\"[^>]*checked");
		assertThat(realmService.getByName("acme").emailMfaEnabled()).isFalse();

		// 2. Configure SMTP provider for acme, then enable Email MFA with 8-digit code & 10-min lifetime
		enableSmtp(acmeRealm.id());
		mockMvc.perform(post("/admin/realms/acme/mfa/email")
						.cookie(adminCookie)
						.with(csrf())
						.param("emailMfaEnabled", "true")
						.param("emailMfaCodeLength", "8")
						.param("emailMfaCodeLifetimeMinutes", "10"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/acme/mfa/email"));

		Realm updatedAcme = realmService.getByName("acme");
		assertThat(updatedAcme.emailMfaEnabled()).isTrue();
		assertThat(updatedAcme.emailMfaCodeLength()).isEqualTo(8);
		assertThat(updatedAcme.emailMfaCodeLifetimeMinutes()).isEqualTo(10);
		assertThat(auditLogService.findPageByRealm(
				acmeRealm.id(), AuditAction.EMAIL_MFA_CONFIG_UPDATED.name(), 0, 10).items()).hasSize(1);

		// 3. Self-lockout guard: master admin without enrolled MFA cannot set mfaPolicy=ALWAYS on master
		mockMvc.perform(post("/admin/realms/master/mfa/policy")
						.cookie(adminCookie)
						.with(csrf())
						.param("mfaPolicy", "ALWAYS"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("/realms/master/account/security")));
		assertThat(realmService.getByName(Realm.MASTER_NAME).mfaPolicy()).isEqualTo(MfaPolicy.NEVER);

		// 4. Setting mfaPolicy=ALWAYS on a different realm (acme) succeeds and records audit event
		mockMvc.perform(post("/admin/realms/acme/mfa/policy")
						.cookie(adminCookie)
						.with(csrf())
						.param("mfaPolicy", "ALWAYS"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/acme/mfa"));
		assertThat(realmService.getByName("acme").mfaPolicy()).isEqualTo(MfaPolicy.ALWAYS);
		assertThat(realmService.getByName("acme").mfaRequired()).isTrue();
		assertThat(auditLogService.findPageByRealm(
				acmeRealm.id(), AuditAction.MFA_POLICY_UPDATED.name(), 0, 10).items()).hasSize(1);

		// Overview page renders both factors and policy choice cards
		mockMvc.perform(get("/admin/realms/acme/mfa").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("/admin/realms/acme/mfa/email")))
				.andExpect(content().string(containsString("value=\"NEVER\"")))
				.andExpect(content().string(containsString("value=\"ALWAYS\"")));
	}

	@Test
	void emailMfaLoginFlowStoresSaltedHashEnforcesMaxAttemptsAndSupportsCrossRealmIsolation() throws Exception {
		enableSmtp(acmeRealm.id());
		realmService.updateEmailMfaConfig(acmeRealm.id(), true, 8, 10);

		Cookie aliceCookie = loginWithoutMfa("acme", "alice", USER_PASSWORD);

		// Enable Email MFA in Account Portal
		mockMvc.perform(post("/realms/acme/account/mfa/email/enable")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("action=\"/realms/acme/account/mfa/email/disable\"")))
				.andExpect(content().string(containsString("data-status=\"success\"")));
		assertThat(userService.getById(acmeRealm.id(), alice.id()).emailMfaEnabled()).isTrue();
		assertThat(auditLogService.findPageByRealm(
				acmeRealm.id(), AuditAction.EMAIL_MFA_ENROLLED.name(), 0, 10).items()).hasSize(1);

		mockMvc.perform(post("/realms/acme/logout").cookie(aliceCookie).with(csrf()))
				.andExpect(status().is3xxRedirection());
		jdbcClient.sql("DELETE FROM audit_logs").update();

		// Step 1 password login -> redirected to /realms/acme/login/mfa
		MvcResult step1 = mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login/mfa"))
				.andExpect(unauthenticated())
				.andReturn();
		Cookie pendingCookie = step1.getResponse().getCookie("SESSION");
		assertThat(pendingCookie).isNotNull();

		// Cross-realm pending session rejected on globex
		mockMvc.perform(get("/realms/globex/login/mfa").cookie(pendingCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/globex/login"));

		// GET /realms/acme/login/mfa auto-dispatches Email OTP and renders Email MFA UI
		MvcResult mfaPageResult = mockMvc.perform(get("/realms/acme/login/mfa").cookie(pendingCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data-resend-cooldown=")))
				.andExpect(content().string(containsString("maxlength=\"8\"")))
				.andExpect(content().string(not(containsString("onclick="))))
				.andReturn();
		assertThat(mfaPageResult.getModelAndView().getModel().get("maskedEmail")).isEqualTo("a***@acme.test");

		ArgumentCaptor<String> plainCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(
				eq(acmeRealm.id()),
				eq("alice@acme.test"),
				any(),
				plainCaptor.capture(),
				any()
		);
		String sentOtp = extractOtp(plainCaptor.getValue(), OTP_8_PATTERN);

		// DB stores salted SHA-256 hash, never plaintext OTP
		EmailMfaChallenge storedChallenge = challengeRepository.findLatestActive(acmeRealm.id(), alice.id()).orElseThrow();
		assertThat(storedChallenge.codeHash())
				.hasSize(64)
				.doesNotContain(sentOtp)
				.isEqualTo(sha256Hex(storedChallenge.salt() + ":" + sentOtp));

		// Audit EMAIL_MFA_CHALLENGE_SENT never leaks OTP
		List<AuditLog> sentLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.EMAIL_MFA_CHALLENGE_SENT.name(), 0, 10)
				.items();
		assertThat(sentLogs).hasSize(1);
		assertThat(String.valueOf(sentLogs.getFirst().details())).doesNotContain(sentOtp);

		// Wrong OTP increments attempts and records EMAIL_MFA_FAILED
		mockMvc.perform(post("/realms/acme/login/mfa")
						.cookie(pendingCookie)
						.with(csrf())
						.param("factor", "email")
						.param("code", "00000000"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login/mfa?factor=email&error"))
				.andExpect(unauthenticated());
		assertThat(challengeRepository.findLatestActive(acmeRealm.id(), alice.id()).orElseThrow().attemptCount())
				.isEqualTo(1);
		assertThat(auditLogService.findPageByRealm(
				acmeRealm.id(), AuditAction.EMAIL_MFA_FAILED.name(), 0, 10).items()).hasSize(1);

		// Valid OTP completes login and rotates session ID
		MvcResult successResult = mockMvc.perform(post("/realms/acme/login/mfa")
						.cookie(pendingCookie)
						.with(csrf())
						.param("factor", "email")
						.param("code", sentOtp))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();
		Cookie fullSession = successResult.getResponse().getCookie("SESSION");
		assertThat(fullSession).isNotNull();
		assertThat(fullSession.getValue()).isNotEqualTo(pendingCookie.getValue());
		assertThat(userSessionService.findActiveByUser(acmeRealm.id(), alice.id())).hasSize(1);
		assertThat(auditLogService.findPageByRealm(
				acmeRealm.id(), AuditAction.EMAIL_MFA_VERIFIED.name(), 0, 10).items()).hasSize(1);
		assertThat(auditLogService.findPageByRealm(
				acmeRealm.id(), AuditAction.MFA_CHALLENGE_SUCCESS.name(), 0, 10).items()).hasSize(1);
		assertThat(auditLogService.findPageByRealm(
				acmeRealm.id(), AuditAction.LOGIN_SUCCESS.name(), 0, 10).items()).hasSize(1);

		// Challenge is consumed and cannot be replayed
		assertThat(challengeRepository.findLatestActive(acmeRealm.id(), alice.id())).isEmpty();
	}

	@Test
	void unverifiedEmailRejectedAndLastFactorGuardProtectsUnderAlwaysPolicy() throws Exception {
		enableSmtp(acmeRealm.id());
		realmService.updateEmailMfaConfig(acmeRealm.id(), true, 6, 5);

		// Bob has an unverified email -> cannot enable Email MFA
		Cookie bobCookie = loginWithoutMfa("acme", "bob", USER_PASSWORD);
		mockMvc.perform(post("/realms/acme/account/mfa/email/enable")
						.cookie(bobCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isUnprocessableContent());
		assertThat(userService.getById(acmeRealm.id(), bob.id()).emailMfaEnabled()).isFalse();

		// Alice enables Email MFA, then realm enforces mfaPolicy = ALWAYS
		Cookie aliceCookie = loginWithoutMfa("acme", "alice", USER_PASSWORD);
		mockMvc.perform(post("/realms/acme/account/mfa/email/enable")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk());
		realmService.updateMfaPolicy(acmeRealm.id(), MfaPolicy.ALWAYS);

		// Cannot disable Email MFA when it is Alice's last remaining factor
		mockMvc.perform(post("/realms/acme/account/mfa/email/disable")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("currentPassword", USER_PASSWORD))
				.andExpect(status().isUnprocessableContent());
		assertThat(userService.getById(acmeRealm.id(), alice.id()).emailMfaEnabled()).isTrue();

		// Alice enrolls TOTP as second factor
		String setupHtml = mockMvc.perform(post("/realms/acme/account/mfa/setup")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andReturn()
				.getResponse()
				.getContentAsString();
		String totpSecret = extractBase32Secret(setupHtml);
		mockMvc.perform(post("/realms/acme/account/mfa/confirm")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("code", totpService.generateCurrentCode(totpSecret, Instant.now())))
				.andExpect(status().isOk());

		// With BOTH factors enrolled, Alice can log in and switch between TOTP and Email MFA
		mockMvc.perform(post("/realms/acme/logout").cookie(aliceCookie).with(csrf()))
				.andExpect(status().is3xxRedirection());
		Cookie pending = mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(redirectedUrl("/realms/acme/login/mfa"))
				.andReturn()
				.getResponse()
				.getCookie("SESSION");

		mockMvc.perform(get("/realms/acme/login/mfa").cookie(pending))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("?factor=totp")))
				.andExpect(content().string(containsString("?factor=email")));

		MvcResult switchResult = mockMvc.perform(get("/realms/acme/login/mfa?factor=email").cookie(pending))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("name=\"factor\" value=\"email\"")))
				.andReturn();
		assertThat(switchResult.getModelAndView().getModel().get("maskedEmail")).isEqualTo("a***@acme.test");

		ArgumentCaptor<String> plainCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(eq(acmeRealm.id()), eq("alice@acme.test"), any(), plainCaptor.capture(), any());
		String otp6 = extractOtp(plainCaptor.getValue(), OTP_6_PATTERN);

		Cookie loggedInWithBoth = mockMvc.perform(post("/realms/acme/login/mfa")
						.cookie(pending)
						.with(csrf())
						.param("factor", "email")
						.param("code", otp6))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn()
				.getResponse()
				.getCookie("SESSION");

		// Now Alice CAN disable Email MFA because TOTP remains active
		mockMvc.perform(post("/realms/acme/account/mfa/email/disable")
						.cookie(loggedInWithBoth)
						.with(csrf())
						.header("HX-Request", "true")
						.param("currentPassword", USER_PASSWORD))
				.andExpect(status().isOk());
		assertThat(userService.getById(acmeRealm.id(), alice.id()).emailMfaEnabled()).isFalse();
		assertThat(totpMfaService.isMfaEnabled(acmeRealm.id(), alice.id())).isTrue();

		// Now TOTP is Alice's last remaining factor -> cannot disable TOTP while ALWAYS
		mockMvc.perform(post("/realms/acme/account/mfa/disable")
						.cookie(loggedInWithBoth)
						.with(csrf())
						.header("HX-Request", "true")
						.param("currentPassword", USER_PASSWORD))
				.andExpect(status().isUnprocessableContent());
		assertThat(totpMfaService.isMfaEnabled(acmeRealm.id(), alice.id())).isTrue();
	}

	@Test
	void emailChangeResetsEmailMfaEnabled() throws Exception {
		enableSmtp(acmeRealm.id());
		realmService.updateEmailMfaConfig(acmeRealm.id(), true, 6, 5);
		alice = userService.setEmailMfaEnabled(acmeRealm.id(), alice.id(), true);
		assertThat(alice.emailMfaEnabled()).isTrue();

		User updated = userService.updateProfile(acmeRealm.id(), alice.id(), "new-alice@acme.test", "Alice", "Smith");
		assertThat(updated.emailVerified()).isFalse();
		assertThat(updated.emailMfaEnabled()).isFalse();
		assertThat(emailMfaService.isEmailMfaUsable(realmService.getByName("acme"), updated)).isFalse();
	}

	@Test
	void adminResetMfaClearsBothTotpAndEmailMfaAndShowsButtonForEmailMfaOnlyUser() throws Exception {
		enableSmtp(acmeRealm.id());
		realmService.updateEmailMfaConfig(acmeRealm.id(), true, 6, 5);
		alice = userService.setEmailMfaEnabled(acmeRealm.id(), alice.id(), true);
		assertThat(userService.getById(acmeRealm.id(), alice.id()).emailMfaEnabled()).isTrue();
		assertThat(totpMfaService.isMfaEnabled(acmeRealm.id(), alice.id())).isFalse();

		Cookie adminCookie = loginWithoutMfa("master", "admin", ADMIN_PASSWORD);
		mockMvc.perform(get("/admin/realms/acme/users/" + alice.id() + "?tab=security").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("MFA enabled")))
				.andExpect(content().string(containsString("Reset MFA")));

		mockMvc.perform(post("/admin/realms/acme/users/" + alice.id() + "/mfa/reset")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Two-factor authentication reset for user.")))
				.andExpect(content().string(containsString("Not configured")));

		assertThat(userService.getById(acmeRealm.id(), alice.id()).emailMfaEnabled()).isFalse();
		assertThat(totpMfaService.isMfaEnabled(acmeRealm.id(), alice.id())).isFalse();

		// Also clear when BOTH TOTP and Email MFA are enabled
		alice = userService.setEmailMfaEnabled(acmeRealm.id(), alice.id(), true);
		String secret = totpMfaService.beginEnrollment(acmeRealm, alice).base32Secret();
		totpMfaService.confirmEnrollment(acmeRealm.id(), alice.id(), totpService.generateCurrentCode(secret, Instant.now()));
		assertThat(totpMfaService.isMfaEnabled(acmeRealm.id(), alice.id())).isTrue();
		assertThat(userService.getById(acmeRealm.id(), alice.id()).emailMfaEnabled()).isTrue();

		mockMvc.perform(post("/admin/realms/acme/users/" + alice.id() + "/mfa/reset")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Not configured")));

		assertThat(userService.getById(acmeRealm.id(), alice.id()).emailMfaEnabled()).isFalse();
		assertThat(totpMfaService.isMfaEnabled(acmeRealm.id(), alice.id())).isFalse();
	}

	@Test
	void passwordlessUserCanDisableMfaFactorsAndSetInitialPasswordWithoutCurrentPassword() throws Exception {
		enableSmtp(acmeRealm.id());
		realmService.updateEmailMfaConfig(acmeRealm.id(), true, 6, 5);
		Cookie aliceCookie = loginWithoutMfa("acme", "alice", USER_PASSWORD);

		// Simulate SSO/passkey-only user (remove password credential while authenticated in session)
		credentialService.deleteAllForUser(acmeRealm.id(), alice.id());
		assertThat(credentialService.hasPassword(acmeRealm.id(), alice.id())).isFalse();

		// Enroll TOTP and Email MFA
		String setupHtml = mockMvc.perform(post("/realms/acme/account/mfa/setup")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andReturn()
				.getResponse()
				.getContentAsString();
		String secret = extractBase32Secret(setupHtml);
		mockMvc.perform(post("/realms/acme/account/mfa/confirm")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("code", totpService.generateCurrentCode(secret, Instant.now())))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("name=\"currentPassword\""))));

		mockMvc.perform(post("/realms/acme/account/mfa/email/enable")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("name=\"currentPassword\""))));

		// Security page omits currentPassword input in all three forms
		mockMvc.perform(get("/realms/acme/account/security").cookie(aliceCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("name=\"currentPassword\""))))
				.andExpect(content().string(containsString("Set password")));

		// Disable TOTP without currentPassword
		mockMvc.perform(post("/realms/acme/account/mfa/disable")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Two-factor authentication disabled.")));
		assertThat(totpMfaService.isMfaEnabled(acmeRealm.id(), alice.id())).isFalse();

		// Disable Email MFA without currentPassword
		mockMvc.perform(post("/realms/acme/account/mfa/email/disable")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Email MFA disabled.")));
		assertThat(userService.getById(acmeRealm.id(), alice.id()).emailMfaEnabled()).isFalse();

		// Set initial password without currentPassword -> response switches to hasPassword=true form
		mockMvc.perform(post("/realms/acme/account/password")
						.cookie(aliceCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("newPassword", "New-Strong-Pass-456!")
						.param("confirmPassword", "New-Strong-Pass-456!"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Your password has been set")))
				.andExpect(content().string(containsString("name=\"currentPassword\"")));
		assertThat(credentialService.hasPassword(acmeRealm.id(), alice.id())).isTrue();
	}

	@Test
	void userApiReturnsMfaEnabledTrueForEmailMfaAndWebAuthn2faUsers() throws Exception {
		enableSmtp(acmeRealm.id());
		realmService.updateEmailMfaConfig(acmeRealm.id(), true, 6, 5);
		realmService.updateMfaSettings(acmeRealm.id(), true, true, true, false, 30, MfaPolicy.NEVER);

		alice = userService.setEmailMfaEnabled(acmeRealm.id(), alice.id(), true);
		jdbcClient.sql("""
				INSERT INTO user_passkeys (id, realm_id, user_id, credential_id, public_key_cose, sign_count, created_at)
				VALUES (:id, :realmId, :userId, :credId, :pubKey, 0, NOW())
				""")
				.param("id", UUID.randomUUID())
				.param("realmId", acmeRealm.id())
				.param("userId", bob.id())
				.param("credId", new byte[] { 1, 2, 3, 4 })
				.param("pubKey", new byte[] { 5, 6, 7, 8 })
				.update();

		OAuth2ClientWithSecret apiClient = clientService.create(
				masterRealm.id(),
				"mfa-api-admin",
				new OAuth2ClientSettings(
						"MFA API Admin",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of(AdminApiScopes.READ, AdminApiScopes.WRITE),
						false,
						false,
						900,
						3600
				)
		);
		MvcResult tokenResult = mockMvc.perform(post("/realms/master/oauth2/token")
						.with(httpBasic(apiClient.client().clientId(), apiClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ))
				.andExpect(status().isOk())
				.andReturn();
		String apiToken = JsonMapper.builder().build()
				.readTree(tokenResult.getResponse().getContentAsString())
				.get("access_token").asString();

		mockMvc.perform(get("/api/v1/realms/acme/users/" + alice.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.mfaEnabled").value(true));

		mockMvc.perform(get("/api/v1/realms/acme/users/" + bob.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.mfaEnabled").value(true));
	}

	private void enableSmtp(UUID realmId) {
		realmSmtpService.saveSettings(
				realmId,
				true,
				"smtp.test",
				587,
				"user",
				"secret",
				"no-reply@acme.test",
				"Acme Corp",
				true,
				false
		);
	}

	private static String sha256Hex(String input) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			return HexFormat.of().formatHex(digest.digest(input.getBytes(StandardCharsets.UTF_8)));
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException(ex);
		}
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

	private static String extractOtp(String body, Pattern pattern) {
		Matcher matcher = pattern.matcher(body);
		assertThat(matcher.find()).as("Expected OTP in email body").isTrue();
		return matcher.group(1);
	}

	private static String extractBase32Secret(String html) {
		Matcher matcher = BASE32_SECRET_PATTERN.matcher(html);
		assertThat(matcher.find()).as("Expected Base32 secret in setup HTML").isTrue();
		return matcher.group(1);
	}

}
