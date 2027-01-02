package com.yigitucun.warden.selfservice;

import java.net.URI;
import java.util.List;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.token.application.ActionTokenService;
import com.yigitucun.warden.token.application.IssuedActionToken;
import com.yigitucun.warden.token.domain.ActionTokenType;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponentsBuilder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.never;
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
class SelfServiceIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "Admin-Correct-Password-123!";
	private static final String INITIAL_PASSWORD = "InitialPass123!";
	private static final String NEW_PASSWORD = "UpdatedPass456!";
	private static final Pattern URL_PATTERN = Pattern.compile("(http://[^\\s<\"']+)");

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
	private IdentityProviderService identityProviderService;

	@Autowired
	private ActionTokenService actionTokenService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	@MockitoBean
	private EmailSender emailSender;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User adminUser;
	private boolean createdMasterRealm;
	private boolean createdAdminUser;

	@BeforeEach
	void setUp() {
		reset(emailSender);
		createdMasterRealm = realmService.findByName(Realm.MASTER_NAME).isEmpty();
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		createdAdminUser = userService.findByUsername(masterRealm.id(), "admin").isEmpty();
		adminUser = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		userService.unlock(masterRealm.id(), adminUser.id());
		credentialService.setPassword(masterRealm.id(), adminUser.id(), ADMIN_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), adminUser.id(), adminRole.id());

		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");
		realmSmtpService.saveSettings(
				acmeRealm.id(), true, "smtp.acme.test", 587, null, null, "noreply@acme.test", "Acme", true, false);
		realmSmtpService.saveSettings(
				globexRealm.id(), true, "smtp.globex.test", 587, null, null, "noreply@globex.test", "Globex", true, false);

		jdbcClient.sql("DELETE FROM user_action_tokens").update();
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		jdbcClient.sql("DELETE FROM user_federated_identities").update();
		jdbcClient.sql("DELETE FROM realm_identity_providers").update();
		jdbcClient.sql("DELETE FROM user_action_tokens").update();
		jdbcClient.sql("DELETE FROM realm_smtp_settings").update();
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
		jdbcClient.sql("DELETE FROM user_roles").update();
		jdbcClient.sql("DELETE FROM roles").update();
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				clientService.findAllByRealm(realm.id()).forEach(client -> clientService.delete(realm.id(), client.id()));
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
	void selfServiceFlagsControlPublicEndpointsLoginLinksAndAdminConfiguration() throws Exception {
		// By default: registrationEnabled = false, passwordResetEnabled = true
		mockMvc.perform(get("/realms/acme/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("Create an account"))))
				.andExpect(content().string(containsString("Forgot password?")));

		mockMvc.perform(get("/realms/acme/register"))
				.andExpect(status().isNotFound());
		mockMvc.perform(post("/realms/acme/register")
						.with(csrf())
						.param("username", "blocked")
						.param("email", "blocked@acme.test")
						.param("password", INITIAL_PASSWORD)
						.param("confirmPassword", INITIAL_PASSWORD))
				.andExpect(status().isNotFound());

		// Admin updates self-service flags via htmx: enable registration, disable password reset
		Cookie adminSession = login("master", "admin", ADMIN_PASSWORD);
		mockMvc.perform(post("/admin/realms/acme/self-service")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("registrationEnabled", "true")
						.param("emailVerificationRequired", "false")
						.param("passwordResetEnabled", "false"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Self-service settings updated.")));

		List<AuditLog> realmUpdates = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.REALM_UPDATED.name(), 0, 10)
				.items();
		assertThat(realmUpdates).hasSize(1);
		assertThat(realmUpdates.getFirst().details()).isEqualTo("self-service");

		// Login page now shows Create an account, hides Forgot password?, and forgot-password returns 404
		mockMvc.perform(get("/realms/acme/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Create an account")))
				.andExpect(content().string(not(containsString("Forgot password?"))));

		mockMvc.perform(get("/realms/acme/register"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Create a new account")))
				.andExpect(content().string(not(containsString("Or continue with"))))
				.andExpect(content().string(not(containsString("Sign in with a passkey"))));

		// Enabled IdPs appear on register page without Passkey button; disabled IdPs stay hidden
		identityProviderService.create(
				acmeRealm.id(), IdentityProviderType.GITHUB, "GitHub", true,
				"acme-github-id", "acme-github-secret", "", true);
		identityProviderService.create(
				acmeRealm.id(), IdentityProviderType.GOOGLE, "Google", false,
				"acme-google-id", "acme-google-secret", "", true);

		mockMvc.perform(get("/realms/acme/register"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Or continue with")))
				.andExpect(content().string(containsString("Continue with GitHub")))
				.andExpect(content().string(containsString("href=\"/realms/acme/broker/github/login\"")))
				.andExpect(content().string(not(containsString("Continue with Google"))))
				.andExpect(content().string(not(containsString("Sign in with a passkey"))))
				.andExpect(content().string(not(containsString("data-passkey-login"))));

		mockMvc.perform(get("/realms/acme/forgot-password"))
				.andExpect(status().isNotFound());
	}

	@Test
	void selfRegistrationEnforcesPasswordPolicyHashesActionTokenAndRequiresEmailVerification() throws Exception {
		realmService.updateSecurityPolicy(acmeRealm.id(), 10, true, true, true, true, true, 5, 900);
		realmService.updateSelfServiceSettings(acmeRealm.id(), true, true, true);

		// Weak password rejected with 422, user not created
		mockMvc.perform(post("/realms/acme/register")
						.with(csrf())
						.param("username", "charlie")
						.param("email", "charlie@acme.test")
						.param("password", "weakpass")
						.param("confirmPassword", "weakpass"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Password does not meet realm policy")));
		assertThat(userService.findByUsername(acmeRealm.id(), "charlie")).isEmpty();

		// Valid registration succeeds and sends verification email
		mockMvc.perform(post("/realms/acme/register")
						.with(csrf())
						.param("username", "charlie")
						.param("email", "charlie@acme.test")
						.param("firstName", "Charlie")
						.param("lastName", "Day")
						.param("password", INITIAL_PASSWORD)
						.param("confirmPassword", INITIAL_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?registered=verify"));

		User charlie = userService.findByUsername(acmeRealm.id(), "charlie").orElseThrow();
		assertThat(charlie.emailVerified()).isFalse();

		List<AuditLog> registerLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.USER_REGISTERED.name(), 0, 10)
				.items();
		assertThat(registerLogs).hasSize(1);
		assertThat(registerLogs.getFirst().targetId()).isEqualTo(charlie.id().toString());

		ArgumentCaptor<String> plainBodyCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(
				eq(acmeRealm.id()),
				eq("charlie@acme.test"),
				anyString(),
				plainBodyCaptor.capture(),
				anyString()
		);
		String rawVerifyToken = extractTokenFromEmailBody(plainBodyCaptor.getValue());

		// Raw token is NEVER stored in plaintext in user_action_tokens (only 64-char SHA-256 hex)
		String storedHash = jdbcClient.sql("SELECT token_hash FROM user_action_tokens WHERE user_id = :userId")
				.param("userId", charlie.id())
				.query(String.class)
				.single();
		assertThat(storedHash).hasSize(64).matches("^[0-9a-f]{64}$").isNotEqualTo(rawVerifyToken);

		// Wrong password for unverified user keeps generic error (anti-enumeration) and tracks brute-force failures
		mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "charlie")
						.param("password", "WrongPass999!"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?error"))
				.andExpect(unauthenticated());
		assertThat(userService.getById(acmeRealm.id(), charlie.id()).failedLoginAttempts()).isEqualTo(1);

		mockMvc.perform(get("/realms/acme/login").param("error", ""))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Invalid username or password, or your account is temporarily locked.")))
				.andExpect(content().string(not(containsString("Please verify your email address before signing in."))));

		// Correct password for unverified user is still rejected, shows email verification warning, and logs clear audit reason
		mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "charlie")
						.param("password", INITIAL_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?error=email_unverified"))
				.andExpect(unauthenticated());

		mockMvc.perform(get("/realms/acme/login").param("error", "email_unverified"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Please verify your email address before signing in.")))
				.andExpect(content().string(not(containsString("Invalid username or password"))));

		mockMvc.perform(get("/realms/acme/login")
						.param("error", "email_unverified")
						.cookie(new Cookie("WARDEN_LANG", "tr")))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Giriş yapmadan önce lütfen e-posta adresinizi doğrulayın.")));

		List<AuditLog> loginFailures = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.LOGIN_FAILURE.name(), 0, 10)
				.items();
		assertThat(loginFailures)
				.extracting(AuditLog::details)
				.contains("Invalid credentials", "Email not verified");

		// Cross-realm verification attempt is rejected, does not echo token, and does not consume token
		mockMvc.perform(get("/realms/globex/verify-email").param("token", rawVerifyToken))
				.andExpect(status().isBadRequest())
				.andExpect(header().string("Referrer-Policy", "no-referrer"))
				.andExpect(header().string("Cache-Control", "no-store"))
				.andExpect(content().string(containsString("invalid or has expired")))
				.andExpect(content().string(not(containsString(rawVerifyToken))));
		assertThat(userService.getById(acmeRealm.id(), charlie.id()).emailVerified()).isFalse();

		// Calling GET twice is strictly read-only (link-scanner safe): never marks email_verified=true or consumes token
		mockMvc.perform(get("/realms/acme/verify-email").param("token", rawVerifyToken))
				.andExpect(status().isOk())
				.andExpect(header().string("Referrer-Policy", "no-referrer"))
				.andExpect(header().string("Cache-Control", "no-store"))
				.andExpect(content().string(containsString("Confirm your email address")))
				.andExpect(content().string(containsString("method=\"post\"")));
		mockMvc.perform(get("/realms/acme/verify-email").param("token", rawVerifyToken))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Verify email")));
		assertThat(userService.getById(acmeRealm.id(), charlie.id()).emailVerified()).isFalse();

		// Valid POST consumes token once, marks email verified, and records EMAIL_VERIFIED audit log
		mockMvc.perform(post("/realms/acme/verify-email")
						.with(csrf())
						.param("token", rawVerifyToken))
				.andExpect(status().isOk())
				.andExpect(header().string("Referrer-Policy", "no-referrer"))
				.andExpect(header().string("Cache-Control", "no-store"))
				.andExpect(content().string(containsString("Your email address has been verified.")));

		assertThat(userService.getById(acmeRealm.id(), charlie.id()).emailVerified()).isTrue();
		assertThat(auditLogService.findPageByRealm(acmeRealm.id(), AuditAction.EMAIL_VERIFIED.name(), 0, 10).items())
				.hasSize(1);

		// Replaying the consumed verification token fails (single-use) on both POST and GET
		mockMvc.perform(post("/realms/acme/verify-email")
						.with(csrf())
						.param("token", rawVerifyToken))
				.andExpect(status().isBadRequest());
		mockMvc.perform(get("/realms/acme/verify-email").param("token", rawVerifyToken))
				.andExpect(status().isBadRequest());

		// Verified user can now sign in
		mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "charlie")
						.param("password", INITIAL_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/account"))
				.andExpect(authenticated());
	}

	@Test
	void passwordResetEnforcesAntiEnumerationTokenLifecycleAndRevokesActiveSessionsAndTokens() throws Exception {
		realmService.updateSecurityPolicy(acmeRealm.id(), 10, true, true, true, true, true, 5, 900);
		User alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		credentialService.setPassword(acmeRealm.id(), alice.id(), INITIAL_PASSWORD);

		// Anti-enumeration: unknown email returns exact same redirect and message without sending email
		mockMvc.perform(post("/realms/acme/forgot-password")
						.with(csrf())
						.param("email", "nonexistent@acme.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/forgot-password?sent"));
		verify(emailSender, never()).send(any(), anyString(), anyString(), anyString(), anyString());
		assertThat(auditLogService.findPageByRealm(acmeRealm.id(), AuditAction.PASSWORD_RESET_REQUESTED.name(), 0, 10).items())
				.isEmpty();

		mockMvc.perform(get("/realms/acme/forgot-password").param("sent", ""))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString(
						"If an account matches that email address, we have sent password reset instructions.")));

		// Known email returns identical redirect, sends reset link, and logs PASSWORD_RESET_REQUESTED
		mockMvc.perform(post("/realms/acme/forgot-password")
						.with(csrf())
						.param("email", "alice@acme.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/forgot-password?sent"));

		ArgumentCaptor<String> firstBodyCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(
				eq(acmeRealm.id()),
				eq("alice@acme.test"),
				anyString(),
				firstBodyCaptor.capture(),
				anyString()
		);
		String firstToken = extractTokenFromEmailBody(firstBodyCaptor.getValue());
		assertThat(auditLogService.findPageByRealm(acmeRealm.id(), AuditAction.PASSWORD_RESET_REQUESTED.name(), 0, 10).items())
				.hasSize(1);

		// Issuing a new reset token invalidates previous unused token for the same user/type
		clearInvocations(emailSender);
		mockMvc.perform(post("/realms/acme/forgot-password")
						.with(csrf())
						.param("email", "alice@acme.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/forgot-password?sent"));

		ArgumentCaptor<String> secondBodyCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(
				eq(acmeRealm.id()),
				eq("alice@acme.test"),
				anyString(),
				secondBodyCaptor.capture(),
				anyString()
		);
		String secondToken = extractTokenFromEmailBody(secondBodyCaptor.getValue());
		assertThat(secondToken).isNotEqualTo(firstToken);

		// First token is now invalidated
		mockMvc.perform(get("/realms/acme/reset-password").param("token", firstToken))
				.andExpect(status().isBadRequest())
				.andExpect(header().string("Referrer-Policy", "no-referrer"))
				.andExpect(header().string("Cache-Control", "no-store"));

		// Expired token is rejected
		jdbcClient.sql("UPDATE user_action_tokens SET expires_at = NOW() - INTERVAL '1 minute' WHERE user_id = :userId")
				.param("userId", alice.id())
				.update();
		mockMvc.perform(post("/realms/acme/reset-password")
						.with(csrf())
						.param("token", secondToken)
						.param("password", NEW_PASSWORD)
						.param("confirmPassword", NEW_PASSWORD))
				.andExpect(status().isBadRequest())
				.andExpect(header().string("Referrer-Policy", "no-referrer"))
				.andExpect(header().string("Cache-Control", "no-store"))
				.andExpect(content().string(containsString("invalid, already used, or has expired")));

		// Establish an active HTTP session and OAuth2 authorization for alice before resetting
		Cookie aliceSession = login("acme", "alice", INITIAL_PASSWORD);
		mockMvc.perform(get("/").cookie(aliceSession))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/account"));
		OAuth2Client client = createClient(acmeRealm.id(), "acme-web");
		insertOAuth2Authorization("auth-reset-test", acmeRealm.id(), client.id(), "alice");

		IssuedActionToken freshReset = actionTokenService.issueToken(
				acmeRealm.id(), alice.id(), ActionTokenType.PASSWORD_RESET);

		// Valid GET /reset-password sets sensitive security headers
		mockMvc.perform(get("/realms/acme/reset-password").param("token", freshReset.rawToken()))
				.andExpect(status().isOk())
				.andExpect(header().string("Referrer-Policy", "no-referrer"))
				.andExpect(header().string("Cache-Control", "no-store"));

		// Cross-realm reset attempt fails and preserves token
		mockMvc.perform(post("/realms/globex/reset-password")
						.with(csrf())
						.param("token", freshReset.rawToken())
						.param("password", NEW_PASSWORD)
						.param("confirmPassword", NEW_PASSWORD))
				.andExpect(status().isBadRequest())
				.andExpect(header().string("Referrer-Policy", "no-referrer"))
				.andExpect(header().string("Cache-Control", "no-store"));

		// Policy-violating password returns 422 without consuming token
		mockMvc.perform(post("/realms/acme/reset-password")
						.with(csrf())
						.param("token", freshReset.rawToken())
						.param("password", "tooweak")
						.param("confirmPassword", "tooweak"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(header().string("Referrer-Policy", "no-referrer"))
				.andExpect(header().string("Cache-Control", "no-store"))
				.andExpect(content().string(containsString("Password does not meet realm policy")));

		// Compliant password completes reset
		mockMvc.perform(post("/realms/acme/reset-password")
						.with(csrf())
						.param("token", freshReset.rawToken())
						.param("password", NEW_PASSWORD)
						.param("confirmPassword", NEW_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(header().string("Referrer-Policy", "no-referrer"))
				.andExpect(header().string("Cache-Control", "no-store"))
				.andExpect(redirectedUrl("/realms/acme/login?reset"));

		assertThat(auditLogService.findPageByRealm(acmeRealm.id(), AuditAction.PASSWORD_RESET_COMPLETED.name(), 0, 10).items())
				.hasSize(1);

		// Active HTTP session and OAuth2 authorizations are revoked immediately
		mockMvc.perform(get("/").cookie(aliceSession))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());
		Long remainingAuths = jdbcClient.sql("SELECT COUNT(*) FROM oauth2_authorizations WHERE realm_id = :realmId")
				.param("realmId", acmeRealm.id())
				.query(Long.class)
				.single();
		assertThat(remainingAuths).isZero();

		// Consumed reset token cannot be reused
		mockMvc.perform(post("/realms/acme/reset-password")
						.with(csrf())
						.param("token", freshReset.rawToken())
						.param("password", "AnotherPass789!")
						.param("confirmPassword", "AnotherPass789!"))
				.andExpect(status().isBadRequest());

		// Old password fails, new password succeeds
		mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", INITIAL_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?error"))
				.andExpect(unauthenticated());

		mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", NEW_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/account"))
				.andExpect(authenticated());
	}

	private Cookie login(String realmName, String username, String password) throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/" + realmName + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

	@Test
	void passwordResetRejectsUnverifiedEmailSilentlyWhenVerificationRequired() throws Exception {
		realmService.updateSelfServiceSettings(acmeRealm.id(), true, true, true);
		User unverified = userService.create(acmeRealm.id(), "unverified-reset", "unverified@acme.test", "Un", "Verified");
		credentialService.setPassword(acmeRealm.id(), unverified.id(), INITIAL_PASSWORD);
		assertThat(unverified.emailVerified()).isFalse();

		// Anti-enumeration: identical redirect to ?sent, but NO email sent, NO token issued, NO audit recorded
		mockMvc.perform(post("/realms/acme/forgot-password")
						.with(csrf())
						.param("email", "unverified@acme.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/forgot-password?sent"));

		verify(emailSender, never()).send(any(), anyString(), anyString(), anyString(), anyString());
		Long tokenCount = jdbcClient.sql("SELECT COUNT(*) FROM user_action_tokens WHERE user_id = :userId")
				.param("userId", unverified.id())
				.query(Long.class)
				.single();
		assertThat(tokenCount).isZero();
		assertThat(auditLogService.findPageByRealm(acmeRealm.id(), AuditAction.PASSWORD_RESET_REQUESTED.name(), 0, 10).items())
				.isEmpty();

		// Once verified, password reset succeeds normally
		userService.setEmailVerified(acmeRealm.id(), unverified.id(), true);
		mockMvc.perform(post("/realms/acme/forgot-password")
						.with(csrf())
						.param("email", "unverified@acme.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/forgot-password?sent"));

		verify(emailSender).send(
				eq(acmeRealm.id()), eq("unverified@acme.test"), anyString(), anyString(), anyString());
	}

	@Test
	void spoofedHostAndForwardedHeadersCannotPoisonPasswordResetOrVerificationLinks() throws Exception {
		realmService.updateSelfServiceSettings(acmeRealm.id(), true, true, true);
		User alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		userService.setEmailVerified(acmeRealm.id(), alice.id(), true);
		credentialService.setPassword(acmeRealm.id(), alice.id(), INITIAL_PASSWORD);

		// 1. Password reset request with spoofed Host and X-Forwarded-* headers
		mockMvc.perform(post("/realms/acme/forgot-password")
						.header("Host", "evil.attacker.test")
						.header("X-Forwarded-Host", "evil.attacker.test")
						.header("X-Forwarded-Proto", "https")
						.with(csrf())
						.param("email", "alice@acme.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/forgot-password?sent"));

		ArgumentCaptor<String> resetTextCaptor = ArgumentCaptor.forClass(String.class);
		ArgumentCaptor<String> resetHtmlCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(
				eq(acmeRealm.id()),
				eq("alice@acme.test"),
				anyString(),
				resetTextCaptor.capture(),
				resetHtmlCaptor.capture()
		);
		assertThat(resetTextCaptor.getValue())
				.contains("http://localhost:8080/realms/acme/reset-password?token=")
				.doesNotContain("evil.attacker.test");
		assertThat(resetHtmlCaptor.getValue())
				.contains("http://localhost:8080/realms/acme/reset-password?token=")
				.doesNotContain("evil.attacker.test");

		// 2. Self-registration email verification with spoofed Host and X-Forwarded-* headers
		clearInvocations(emailSender);
		mockMvc.perform(post("/realms/acme/register")
						.header("Host", "evil.attacker.test")
						.header("X-Forwarded-Host", "evil.attacker.test")
						.header("X-Forwarded-Proto", "https")
						.with(csrf())
						.param("username", "mallory")
						.param("email", "mallory@acme.test")
						.param("firstName", "Mallory")
						.param("lastName", "Test")
						.param("password", INITIAL_PASSWORD)
						.param("confirmPassword", INITIAL_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?registered=verify"));

		ArgumentCaptor<String> verifyTextCaptor = ArgumentCaptor.forClass(String.class);
		ArgumentCaptor<String> verifyHtmlCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(
				eq(acmeRealm.id()),
				eq("mallory@acme.test"),
				anyString(),
				verifyTextCaptor.capture(),
				verifyHtmlCaptor.capture()
		);
		assertThat(verifyTextCaptor.getValue())
				.contains("http://localhost:8080/realms/acme/verify-email?token=")
				.doesNotContain("evil.attacker.test");
		assertThat(verifyHtmlCaptor.getValue())
				.contains("http://localhost:8080/realms/acme/verify-email?token=")
				.doesNotContain("evil.attacker.test");
	}

	private static String extractTokenFromEmailBody(String emailBody) {
		Matcher matcher = URL_PATTERN.matcher(emailBody);
		assertThat(matcher.find()).as("Expected verification/reset URL in email body").isTrue();
		String url = matcher.group(1);
		String token = UriComponentsBuilder.fromUri(URI.create(url)).build().getQueryParams().getFirst("token");
		assertThat(token).isNotBlank();
		return token;
	}

	private OAuth2Client createClient(UUID realmId, String clientId) {
		OAuth2ClientSettings settings = new OAuth2ClientSettings(
				clientId + " App",
				List.of("client_secret_basic"),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
				List.of("https://app.example.com/callback"),
				List.of(),
				List.of("openid"),
				true,
				false,
				300,
				3600
		);
		return clientService.create(realmId, clientId, settings).client();
	}

	private void insertOAuth2Authorization(String id, UUID realmId, UUID clientId, String principalName) {
		jdbcClient.sql("""
				INSERT INTO oauth2_authorizations (id, realm_id, registered_client_id, principal_name, authorization_grant_type)
				VALUES (:id, :realmId, :clientId, :principalName, 'authorization_code')
				""")
				.param("id", id)
				.param("realmId", realmId)
				.param("clientId", clientId)
				.param("principalName", principalName)
				.update();
	}

}
