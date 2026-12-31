package com.yigitucun.warden.passwordless;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.accesscontrol.application.AccessRuleService;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleMatchType;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleType;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TotpService;
import com.yigitucun.warden.mfa.application.TotpSetupData;
import com.yigitucun.warden.passwordless.application.PasswordlessAuthService;
import com.yigitucun.warden.passwordless.domain.PasswordlessChallengePurpose;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.AccessMode;
import com.yigitucun.warden.realm.domain.MfaPolicy;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.retention.application.DataRetentionResult;
import com.yigitucun.warden.retention.application.DataRetentionService;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponentsBuilder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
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
class PasswordlessEmailIntegrationTest extends AbstractIntegrationTest {

	private static final String PASSWORD = "StrongPassword123!";
	private static final Pattern OTP_PATTERN = Pattern.compile("\\b([0-9]{6})\\b");
	private static final Pattern MAGIC_URL_PATTERN = Pattern.compile("(http://[^\\s<\"']+/login/magic\\?token=[^\\s<\"']+)");
	private static final Pattern VERIFY_URL_PATTERN = Pattern.compile("(http://[^\\s<\"']+/verify-email\\?token=[^\\s<\"']+)");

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
	private RealmSmtpService realmSmtpService;

	@Autowired
	private OAuth2ClientService oauth2ClientService;

	@Autowired
	private TotpMfaService totpMfaService;

	@Autowired
	private TotpService totpService;

	@Autowired
	private PasswordlessAuthService passwordlessAuthService;

	@Autowired
	private AccessRuleService accessRuleService;

	@Autowired
	private AttackProtectionSettingsService attackProtectionSettingsService;

	@Autowired
	private DataRetentionService dataRetentionService;

	@Autowired
	private JdbcClient jdbcClient;

	@MockitoBean
	private EmailSender emailSender;

	private Realm masterRealm;
	private Realm realmA;
	private Realm realmB;
	private User adminUser;
	private User alice;
	private User bob;

	@BeforeEach
	void setUp() {
		reset(emailSender);
		cleanupTestRealms();
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		adminUser = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		userService.unlock(masterRealm.id(), adminUser.id());
		credentialService.setPassword(masterRealm.id(), adminUser.id(), PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), adminUser.id(), adminRole.id());

		realmA = realmService.create("pwless-a", "Passwordless Alpha");
		realmB = realmService.create("pwless-b", "Passwordless Beta");
		enableSmtp(realmA.id());
		enableSmtp(realmB.id());

		alice = userService.create(realmA.id(), "alice", "alice@alpha.test", "Alice", "Alpha");
		userService.setEmailVerified(realmA.id(), alice.id(), true);
		credentialService.setPassword(realmA.id(), alice.id(), PASSWORD);

		bob = userService.create(realmB.id(), "bob", "bob@beta.test", "Bob", "Beta");
		userService.setEmailVerified(realmB.id(), bob.id(), true);
		credentialService.setPassword(realmB.id(), bob.id(), PASSWORD);
	}

	@AfterEach
	void tearDown() {
		cleanupTestRealms();
	}

	private void cleanupTestRealms() {
		for (String name : List.of("pwless-a", "pwless-b")) {
			realmService.findByName(name).ifPresent(realm -> {
				jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :id").param("id", realm.id()).update();
				jdbcClient.sql("DELETE FROM passwordless_login_challenges WHERE realm_id = :id").param("id", realm.id()).update();
				jdbcClient.sql("DELETE FROM user_sessions WHERE realm_id = :id").param("id", realm.id()).update();
				jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :id").param("id", realm.id()).update();
				jdbcClient.sql("DELETE FROM users WHERE realm_id = :id").param("id", realm.id()).update();
				realmService.delete(realm.id());
			});
		}
	}

	@Test
	void loginPageHidesPasswordlessWhenDisabledAndShowsWhenEnabled() throws Exception {
		mockMvc.perform(get("/realms/pwless-a/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("/realms/pwless-a/login/email"))));

		realmService.updateEmailAuthSettings(realmA.id(), true, false, true, false);

		MvcResult result = mockMvc.perform(get("/realms/pwless-a/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("/realms/pwless-a/login/email")))
				.andReturn();
		assertStrictCsp(result.getResponse().getContentAsString());
	}

	@Test
	void emailOtpPrimaryLoginHappyPathAndResumesOAuth2AuthorizeSavedRequest() throws Exception {
		realmService.updateEmailAuthSettings(realmA.id(), true, false, true, false);

		// Create an OAuth2 Authorization Code + PKCE public client
		oauth2ClientService.create(
				realmA.id(),
				"spa-pwless",
				new OAuth2ClientSettings(
						"SPA Passwordless",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("http://localhost:3000/callback"),
						List.of(),
						List.of("openid", "profile", "email"),
						true,
						false,
						false,
						300,
						3600
				)
		);

		// Verify Realm API DTO exposes the 4 flags accurately
		var realmDto = com.yigitucun.warden.api.web.dto.RealmApiDtos.RealmResponse.from(realmService.getById(realmA.id()));
		assertThat(realmDto.selfService().emailVerificationLinkEnabled()).isTrue();
		assertThat(realmDto.selfService().emailVerificationCodeEnabled()).isFalse();
		assertThat(realmDto.selfService().passwordlessEmailOtpEnabled()).isTrue();
		assertThat(realmDto.selfService().passwordlessMagicLinkEnabled()).isFalse();

		String codeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
		String codeChallenge = Base64.getUrlEncoder().withoutPadding()
				.encodeToString(sha256Bytes(codeVerifier));

		// 1. Start OAuth2 authorize flow -> redirects to /realms/pwless-a/login, saving SavedRequest in session
		MvcResult authStart = mockMvc.perform(get("/realms/pwless-a/oauth2/authorize")
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "spa-pwless")
						.queryParam("redirect_uri", "http://localhost:3000/callback")
						.queryParam("scope", "openid profile email")
						.queryParam("code_challenge", codeChallenge)
						.queryParam("code_challenge_method", "S256")
						.queryParam("state", "xyz123"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pwless-a/login"))
				.andReturn();
		Cookie sessionCookie = authStart.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();

		// 2. Open email OTP request form (assert strict CSP)
		MvcResult emailForm = mockMvc.perform(get("/realms/pwless-a/login/email").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andReturn();
		assertStrictCsp(emailForm.getResponse().getContentAsString());

		// 3. Submit email to request 6-digit OTP
		MvcResult requestResult = mockMvc.perform(post("/realms/pwless-a/login/email")
						.cookie(sessionCookie)
						.with(csrf())
						.param("method", "otp")
						.param("email", "alice@alpha.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pwless-a/login/email/verify?sent"))
				.andReturn();
		sessionCookie = requestResult.getResponse().getCookie("SESSION") != null
				? requestResult.getResponse().getCookie("SESSION")
				: sessionCookie;

		// Extract 6-digit OTP from sent email
		ArgumentCaptor<String> plainCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(eq(realmA.id()), eq("alice@alpha.test"), any(), plainCaptor.capture(), any());
		String otpCode = extractOtp(plainCaptor.getValue());
		assertThat(otpCode).hasSize(6);

		// Confirm raw OTP is NOT stored in database
		String storedHash = jdbcClient.sql("""
				SELECT secret_hash FROM passwordless_login_challenges
				WHERE realm_id = :realmId AND user_id = :userId AND purpose = 'LOGIN_EMAIL_OTP'
				ORDER BY created_at DESC LIMIT 1
				""")
				.param("realmId", realmA.id())
				.param("userId", alice.id())
				.query(String.class)
				.single();
		assertThat(storedHash).isNotEqualTo(otpCode).hasSize(64);

		// 4. Open OTP verify screen (assert strict CSP)
		MvcResult otpPage = mockMvc.perform(get("/realms/pwless-a/login/email/verify").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andReturn();
		assertStrictCsp(otpPage.getResponse().getContentAsString());

		// 5. Submit valid OTP -> authenticated AND redirected back to SavedRequest (/oauth2/authorize)
		MvcResult verifyResult = mockMvc.perform(post("/realms/pwless-a/login/email/verify")
						.cookie(sessionCookie)
						.with(csrf())
						.param("code", otpCode))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated().withUsername("alice"))
				.andReturn();

		String location = verifyResult.getResponse().getRedirectedUrl();
		assertThat(location).startsWith("/realms/pwless-a/oauth2/authorize");
		assertThat(location).contains("client_id=spa-pwless");

		// Session fixation protection: session ID rotated
		Cookie newSessionCookie = verifyResult.getResponse().getCookie("SESSION");
		assertThat(newSessionCookie).isNotNull();
		assertThat(newSessionCookie.getValue()).isNotEqualTo(sessionCookie.getValue());

		// UserSession persisted
		long sessionCount = jdbcClient.sql("""
				SELECT count(*) FROM user_sessions WHERE realm_id = :realmId AND user_id = :userId
				""")
				.param("realmId", realmA.id())
				.param("userId", alice.id())
				.query(Long.class)
				.single();
		assertThat(sessionCount).isGreaterThanOrEqualTo(1L);

		// Follow redirected /oauth2/authorize -> receives authorization code cleanly!
		MvcResult codeResult = mockMvc.perform(get(URI.create(location))
						.accept(MediaType.TEXT_HTML)
						.cookie(newSessionCookie))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(codeResult.getResponse().getRedirectedUrl())
				.startsWith("http://localhost:3000/callback?code=")
				.contains("state=xyz123");
	}

	@Test
	void magicLinkGetDoesNotConsumeAndPostConsumesAtomicallyOnce() throws Exception {
		realmService.updateEmailAuthSettings(realmA.id(), true, false, false, true);

		mockMvc.perform(post("/realms/pwless-a/login/email")
						.with(csrf())
						.param("method", "magic_link")
						.param("email", "alice@alpha.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pwless-a/login/email?method=magic_link&sent=magic_link"));

		ArgumentCaptor<String> plainCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(eq(realmA.id()), eq("alice@alpha.test"), any(), plainCaptor.capture(), any());
		String magicUrl = extractMagicUrl(plainCaptor.getValue());
		String rawToken = UriComponentsBuilder.fromUriString(magicUrl).build().getQueryParams().getFirst("token");
		assertThat(rawToken).isNotBlank();

		// Confirm raw token is NOT stored in DB
		String storedHash = jdbcClient.sql("""
				SELECT secret_hash FROM passwordless_login_challenges
				WHERE realm_id = :realmId AND user_id = :userId AND purpose = 'LOGIN_MAGIC_LINK'
				ORDER BY created_at DESC LIMIT 1
				""")
				.param("realmId", realmA.id())
				.param("userId", alice.id())
				.query(String.class)
				.single();
		assertThat(storedHash).isNotEqualTo(rawToken).isEqualTo(sha256Hex(rawToken));

		// Multiple GETs (email scanners / prefetchers) must NOT consume the token
		for (int i = 0; i < 3; i++) {
			MvcResult getConfirm = mockMvc.perform(get("/realms/pwless-a/login/magic").param("token", rawToken))
					.andExpect(status().isOk())
					.andExpect(header().string("Referrer-Policy", "no-referrer"))
					.andExpect(header().string("Cache-Control", containsString("no-store")))
					.andExpect(unauthenticated())
					.andReturn();
			assertStrictCsp(getConfirm.getResponse().getContentAsString());
		}

		// Cross-realm: same token on Realm B MUST fail
		mockMvc.perform(get("/realms/pwless-b/login/magic").param("token", rawToken))
				.andExpect(status().isNotFound());
		realmService.updateEmailAuthSettings(realmB.id(), true, false, true, true);
		mockMvc.perform(get("/realms/pwless-b/login/magic").param("token", rawToken))
				.andExpect(status().isBadRequest())
				.andExpect(unauthenticated());
		mockMvc.perform(post("/realms/pwless-b/login/magic").with(csrf()).param("token", rawToken))
				.andExpect(status().isBadRequest())
				.andExpect(unauthenticated());

		// First POST on Realm A consumes token and authenticates user
		mockMvc.perform(post("/realms/pwless-a/login/magic")
						.with(csrf())
						.param("token", rawToken))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated().withUsername("alice"));

		// Second POST fails with 400
		mockMvc.perform(post("/realms/pwless-a/login/magic")
						.with(csrf())
						.param("token", rawToken))
				.andExpect(status().isBadRequest())
				.andExpect(unauthenticated());
	}

	@Test
	void otpAttemptCapExpirationAndSupersedingWorkProperly() {
		realmService.updateEmailAuthSettings(realmA.id(), true, false, true, false);
		realmA = realmService.getById(realmA.id());

		// 1. Issue first OTP and exhaust 5 wrong attempts
		passwordlessAuthService.requestEmailOtpLogin(realmA, "alice@alpha.test", "127.0.0.1", "JUnit");
		ArgumentCaptor<String> plainCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(eq(realmA.id()), eq("alice@alpha.test"), any(), plainCaptor.capture(), any());
		String firstCode = extractOtp(plainCaptor.getValue());
		String wrongCode = firstCode.equals("000000") ? "111111" : "000000";

		for (int i = 0; i < 5; i++) {
			assertThat(passwordlessAuthService.verifyEmailOtpLogin(realmA, "alice@alpha.test", wrongCode, "127.0.0.1", "JUnit"))
					.isEmpty();
		}
		// Correct code must now fail because challenge was invalidated on 5th wrong attempt
		assertThat(passwordlessAuthService.verifyEmailOtpLogin(realmA, "alice@alpha.test", firstCode, "127.0.0.1", "JUnit"))
				.isEmpty();

		// 2. Test explicit superseding via verification code (bypasses login cooldown cache cleanly)
		realmService.updateEmailAuthSettings(realmA.id(), true, true, true, false);
		realmA = realmService.getById(realmA.id());
		User charlie = userService.create(realmA.id(), "charlie", "charlie@alpha.test", "Charlie", "Alpha");
		String firstVerifyCode = passwordlessAuthService.issueVerificationCode(realmA, charlie);
		String secondVerifyCode = passwordlessAuthService.issueVerificationCode(realmA, charlie);
		if (firstVerifyCode.equals(secondVerifyCode)) {
			secondVerifyCode = passwordlessAuthService.issueVerificationCode(realmA, charlie);
		}
		assertThat(passwordlessAuthService.verifyEmailCode(realmA, "charlie@alpha.test", firstVerifyCode, "127.0.0.1", "JUnit"))
				.isEmpty();
		assertThat(passwordlessAuthService.verifyEmailCode(realmA, "charlie@alpha.test", secondVerifyCode, "127.0.0.1", "JUnit"))
				.isPresent();

		// 3. Test expiration on login OTP
		clearInvocations(emailSender);
		User eve = userService.create(realmA.id(), "eve", "eve@alpha.test", "Eve", "Alpha");
		userService.setEmailVerified(realmA.id(), eve.id(), true);
		passwordlessAuthService.requestEmailOtpLogin(realmA, "eve@alpha.test", "127.0.0.1", "JUnit");
		verify(emailSender).send(eq(realmA.id()), eq("eve@alpha.test"), any(), plainCaptor.capture(), any());
		String oldCode = extractOtp(plainCaptor.getValue());

		// Expire the challenge explicitly in DB
		jdbcClient.sql("""
				UPDATE passwordless_login_challenges
				SET expires_at = :past
				WHERE realm_id = :realmId AND user_id = :userId
				""")
				.param("past", Timestamp.from(Instant.now().minusSeconds(60)))
				.param("realmId", realmA.id())
				.param("userId", eve.id())
				.update();
		assertThat(passwordlessAuthService.verifyEmailOtpLogin(realmA, "eve@alpha.test", oldCode, "127.0.0.1", "JUnit"))
				.isEmpty();

		// Cross-realm check: Realm B cannot verify Eve's OTP
		realmService.updateEmailAuthSettings(realmB.id(), true, false, true, false);
		realmB = realmService.getById(realmB.id());
		assertThat(passwordlessAuthService.verifyEmailOtpLogin(realmB, "eve@alpha.test", oldCode, "127.0.0.1", "JUnit"))
				.isEmpty();
	}

	@Test
	void concurrentMagicLinkDoubleConsumeAllowsOnlyOneSuccess() throws Exception {
		realmService.updateEmailAuthSettings(realmA.id(), true, false, false, true);
		realmA = realmService.getById(realmA.id());

		passwordlessAuthService.requestMagicLinkLogin(
				realmA, "alice@alpha.test", "http://localhost:8080", "127.0.0.1", "JUnit");
		ArgumentCaptor<String> plainCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(eq(realmA.id()), eq("alice@alpha.test"), any(), plainCaptor.capture(), any());
		String rawToken = UriComponentsBuilder.fromUriString(extractMagicUrl(plainCaptor.getValue()))
				.build().getQueryParams().getFirst("token");

		int threads = 6;
		CountDownLatch ready = new CountDownLatch(threads);
		CountDownLatch start = new CountDownLatch(1);
		AtomicInteger successes = new AtomicInteger();

		try (ExecutorService executor = Executors.newFixedThreadPool(threads)) {
			List<Future<Boolean>> futures = java.util.stream.IntStream.range(0, threads)
					.mapToObj(i -> executor.submit((Callable<Boolean>) () -> {
						ready.countDown();
						start.await();
						Optional<User> result = passwordlessAuthService.consumeMagicLinkLogin(
								realmA, rawToken, "127.0.0.1", "RaceTest");
						if (result.isPresent()) {
							successes.incrementAndGet();
							return true;
						}
						return false;
					}))
					.toList();

			ready.await();
			start.countDown();
			for (Future<Boolean> future : futures) {
				future.get();
			}
		}

		assertThat(successes.get()).isEqualTo(1);
	}

	@Test
	void unknownDisabledBlockedAndInviteOnlyEmailsNeverCreateAccountAndReturnNeutralResponse() throws Exception {
		realmService.updateAccessSettings(realmA.id(), AccessMode.INVITE_ONLY, false);
		realmService.updateEmailAuthSettings(realmA.id(), true, false, true, true);
		attackProtectionSettingsService.updateSignupProtection(realmA.id(), true, true, true);

		User disabledUser = userService.create(realmA.id(), "disabled-u", "disabled@alpha.test", "Dis", "Abled");
		userService.setEnabled(realmA.id(), disabledUser.id(), false);

		accessRuleService.create(realmA.id(), AccessRuleType.BLOCK, AccessRuleMatchType.EMAIL, "blocked@alpha.test", "abuse", null, null, null, null);

		// Unknown email under INVITE_ONLY
		mockMvc.perform(post("/realms/pwless-a/login/email")
						.with(csrf())
						.param("method", "otp")
						.param("email", "nobody@alpha.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pwless-a/login/email/verify?sent"));

		// Unknown email magic link under INVITE_ONLY
		mockMvc.perform(post("/realms/pwless-a/login/email")
						.with(csrf())
						.param("method", "magic_link")
						.param("email", "blocked@alpha.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pwless-a/login/email?method=magic_link&sent=magic_link"));

		// Disabled user OTP
		mockMvc.perform(post("/realms/pwless-a/login/email")
						.with(csrf())
						.param("method", "otp")
						.param("email", "disabled@alpha.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pwless-a/login/email/verify?sent"));

		// Under WAITLIST mode
		realmService.updateAccessSettings(realmA.id(), AccessMode.WAITLIST, false);
		mockMvc.perform(post("/realms/pwless-a/login/email")
						.with(csrf())
						.param("method", "magic_link")
						.param("email", "waitlist-ghost@alpha.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pwless-a/login/email?method=magic_link&sent=magic_link"));

		// No emails sent, no accounts auto-created
		verify(emailSender, never()).send(eq(realmA.id()), anyString(), anyString(), anyString(), anyString());
		assertThat(userService.findByEmail(realmA.id(), "nobody@alpha.test")).isEmpty();
		assertThat(userService.findByEmail(realmA.id(), "blocked@alpha.test")).isEmpty();
		assertThat(userService.findByEmail(realmA.id(), "waitlist-ghost@alpha.test")).isEmpty();
	}

	@Test
	void unverifiedUserCannotRequestPasswordlessOtpOrMagicLinkWhenEmailVerificationRequired() throws Exception {
		realmService.updateSelfServiceSettings(realmA.id(), true, true, true);
		realmService.updateEmailAuthSettings(realmA.id(), true, false, true, true);

		User unverified = userService.create(
				realmA.id(), "unverified-pwless", "unverified-pwless@alpha.test", "Un", "Verified");
		assertThat(unverified.emailVerified()).isFalse();

		// Both Email OTP and Magic Link return neutral anti-enumeration redirects without sending emails or creating challenges
		mockMvc.perform(post("/realms/pwless-a/login/email")
						.with(csrf())
						.param("method", "otp")
						.param("email", "unverified-pwless@alpha.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pwless-a/login/email/verify?sent"));

		mockMvc.perform(post("/realms/pwless-a/login/email")
						.with(csrf())
						.param("method", "magic_link")
						.param("email", "unverified-pwless@alpha.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pwless-a/login/email?method=magic_link&sent=magic_link"));

		verify(emailSender, never()).send(eq(realmA.id()), eq("unverified-pwless@alpha.test"), any(), any(), any());
		Long challengeCount = jdbcClient.sql(
				"SELECT COUNT(*) FROM passwordless_login_challenges WHERE realm_id = :realmId AND user_id = :userId")
				.param("realmId", realmA.id())
				.param("userId", unverified.id())
				.query(Long.class)
				.single();
		assertThat(challengeCount).isZero();
	}

	@Test
	void passwordlessCannotBypassTotpWhenMfaPolicyAlways() throws Exception {
		realmService.updateEmailAuthSettings(realmA.id(), true, false, false, true);
		realmService.updateMfaPolicy(realmA.id(), MfaPolicy.ALWAYS);
		realmA = realmService.getById(realmA.id());

		// Enroll TOTP for Alice
		TotpSetupData setup = totpMfaService.beginEnrollment(realmA, alice);
		long enrollStep = totpService.timeStep(Instant.now());
		String currentCode = totpService.generateCodeAtStep(setup.base32Secret(), enrollStep - 1);
		totpMfaService.confirmEnrollment(realmA.id(), alice.id(), currentCode);
		assertThat(totpMfaService.isMfaEnabled(realmA.id(), alice.id())).isTrue();

		// Request magic link & consume via POST -> MUST redirect to /login/mfa (NOT authenticated yet!)
		passwordlessAuthService.requestMagicLinkLogin(
				realmA, "alice@alpha.test", "http://localhost:8080", "127.0.0.1", "JUnit");
		ArgumentCaptor<String> plainCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(eq(realmA.id()), eq("alice@alpha.test"), any(), plainCaptor.capture(), any());
		String rawToken = UriComponentsBuilder.fromUriString(extractMagicUrl(plainCaptor.getValue()))
				.build().getQueryParams().getFirst("token");

		MvcResult magicPost = mockMvc.perform(post("/realms/pwless-a/login/magic")
						.with(csrf())
						.param("token", rawToken))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pwless-a/login/mfa"))
				.andExpect(unauthenticated())
				.andReturn();

		Cookie pendingSession = magicPost.getResponse().getCookie("SESSION");
		assertThat(pendingSession).isNotNull();

		// Complete TOTP step (use current step, newer than enrollStep - 1) -> now authenticated!
		String mfaCode = totpService.generateCurrentCode(setup.base32Secret(), Instant.now());
		mockMvc.perform(post("/realms/pwless-a/login/mfa")
						.cookie(pendingSession)
						.with(csrf())
						.param("factor", "totp")
						.param("code", mfaCode))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated().withUsername("alice"));
	}

	@Test
	void signupVerificationViaSixDigitCodeAndDualModeWork() throws Exception {
		// Code-only mode
		realmService.updateAccessSettings(realmA.id(), AccessMode.OPEN, false);
		realmService.updateEmailAuthSettings(realmA.id(), false, true, false, false);
		realmService.updateSelfServiceSettings(realmA.id(), true, true, true);

		MvcResult regResult = mockMvc.perform(post("/realms/pwless-a/register")
						.with(csrf())
						.param("username", "dave")
						.param("email", "dave@alpha.test")
						.param("firstName", "Dave")
						.param("lastName", "Code")
						.param("password", PASSWORD)
						.param("confirmPassword", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pwless-a/verify-email/code?registered=verify"))
				.andReturn();

		Cookie session = regResult.getResponse().getCookie("SESSION");
		ArgumentCaptor<String> plainCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(eq(realmA.id()), eq("dave@alpha.test"), any(), plainCaptor.capture(), any());
		String code = extractOtp(plainCaptor.getValue());

		// GET screen renders with strict CSP
		MvcResult codePage = mockMvc.perform(get("/realms/pwless-a/verify-email/code").cookie(session))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("dave@alpha.test")))
				.andReturn();
		assertStrictCsp(codePage.getResponse().getContentAsString());

		// Wrong code fails
		mockMvc.perform(post("/realms/pwless-a/verify-email/code")
						.cookie(session)
						.with(csrf())
						.param("email", "dave@alpha.test")
						.param("code", code.equals("000000") ? "111111" : "000000"))
				.andExpect(status().isBadRequest());

		// Correct code verifies email
		mockMvc.perform(post("/realms/pwless-a/verify-email/code")
						.cookie(session)
						.with(csrf())
						.param("email", "dave@alpha.test")
						.param("code", code))
				.andExpect(status().isOk());

		User dave = userService.findByEmail(realmA.id(), "dave@alpha.test").orElseThrow();
		assertThat(dave.emailVerified()).isTrue();

		// Dual mode (both link AND code enabled) sends both emails
		clearInvocations(emailSender);
		realmService.updateEmailAuthSettings(realmA.id(), true, true, false, false);
		mockMvc.perform(post("/realms/pwless-a/register")
						.with(csrf())
						.param("username", "erin")
						.param("email", "erin@alpha.test")
						.param("firstName", "Erin")
						.param("lastName", "Both")
						.param("password", PASSWORD)
						.param("confirmPassword", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pwless-a/login?registered=verify"));

		ArgumentCaptor<String> dualBodies = ArgumentCaptor.forClass(String.class);
		verify(emailSender, org.mockito.Mockito.times(2))
				.send(eq(realmA.id()), eq("erin@alpha.test"), any(), dualBodies.capture(), any());
		assertThat(dualBodies.getAllValues().stream().anyMatch(b -> VERIFY_URL_PATTERN.matcher(b).find())).isTrue();
		assertThat(dualBodies.getAllValues().stream().anyMatch(b -> OTP_PATTERN.matcher(b).find())).isTrue();
	}

	@Test
	void validationPreventsDisablingBothVerificationMethodsWhileRequired() throws Exception {
		realmService.updateSelfServiceSettings(realmA.id(), true, true, true);

		assertThatThrownBy(() -> realmService.updateEmailAuthSettings(realmA.id(), false, false, false, false))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("At least one email verification method");

		// Admin UI returns 422 inline error when disabling both methods while verification is required
		Cookie adminSession = loginAsMasterAdmin();
		MvcResult adminError = mockMvc.perform(post("/admin/realms/pwless-a/self-service")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("accessMode", "OPEN")
						.param("emailVerificationRequired", "true")
						.param("emailAuthFieldsPresent", "true"))
				.andExpect(status().isUnprocessableContent())
				.andReturn();
		assertThat(adminError.getResponse().getContentAsString())
				.contains("At least one email verification method");

		// Admin UI shows SMTP warning when email delivery is disabled
		realmSmtpService.saveSettings(realmA.id(), false, "smtp.test", 587, "user", "secret",
				"no-reply@acme.test", "Acme", true, false);
		MvcResult detailPage = mockMvc.perform(get("/admin/realms/pwless-a").cookie(adminSession))
				.andExpect(status().isOk())
				.andReturn();
		assertThat(detailPage.getResponse().getContentAsString())
				.contains("Email delivery is not configured");
		assertStrictCsp(detailPage.getResponse().getContentAsString());
	}

	@Test
	void retentionPurgesExpiredAndConsumedPasswordlessChallenges() {
		realmService.updateEmailAuthSettings(realmA.id(), true, false, true, false);
		realmA = realmService.getById(realmA.id());
		passwordlessAuthService.requestEmailOtpLogin(realmA, "alice@alpha.test", "127.0.0.1", "JUnit");

		// Age challenge past retention grace window (default 7d)
		Instant oldTime = Instant.now().minus(30, ChronoUnit.DAYS);
		jdbcClient.sql("""
				UPDATE passwordless_login_challenges
				SET expires_at = :old, created_at = :old, last_sent_at = :old
				WHERE realm_id = :realmId AND user_id = :userId
				""")
				.param("old", Timestamp.from(oldTime))
				.param("realmId", realmA.id())
				.param("userId", alice.id())
				.update();

		DataRetentionResult result = dataRetentionService.runCleanup();
		assertThat(result.passwordlessChallengesDeleted()).isGreaterThanOrEqualTo(1);
	}

	private void enableSmtp(UUID realmId) {
		realmSmtpService.saveSettings(
				realmId,
				true,
				"smtp.test",
				587,
				"user",
				"secret",
				"no-reply@alpha.test",
				"Alpha Corp",
				true,
				false
		);
	}

	private void expireCooldownInDb(UUID realmId, UUID userId) {
		jdbcClient.sql("""
				UPDATE passwordless_login_challenges
				SET last_sent_at = :past
				WHERE realm_id = :realmId AND user_id = :userId
				""")
				.param("past", Timestamp.from(Instant.now().minusSeconds(120)))
				.param("realmId", realmId)
				.param("userId", userId)
				.update();
	}

	private Cookie loginAsMasterAdmin() throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", "admin")
						.param("password", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();
		Cookie cookie = result.getResponse().getCookie("SESSION");
		assertThat(cookie).isNotNull();
		return cookie;
	}

	private static String extractOtp(String plainText) {
		Matcher matcher = OTP_PATTERN.matcher(plainText);
		assertThat(matcher.find()).as("Expected 6-digit OTP in email: %s", plainText).isTrue();
		return matcher.group(1);
	}

	private static String extractMagicUrl(String plainText) {
		Matcher matcher = MAGIC_URL_PATTERN.matcher(plainText);
		assertThat(matcher.find()).as("Expected magic link URL in email: %s", plainText).isTrue();
		return matcher.group(1);
	}

	private static void assertStrictCsp(String html) {
		assertThat(html).doesNotMatch("(?i)<script(?![^>]*\\bsrc=)");
		assertThat(html).doesNotMatch("(?i)\\son[a-z]+\\s*=");
		assertThat(html).doesNotMatch("(?i)\\sstyle\\s*=");
	}

	private static byte[] sha256Bytes(String input) {
		try {
			return MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException(ex);
		}
	}

	private static String sha256Hex(String input) {
		return java.util.HexFormat.of().formatHex(sha256Bytes(input));
	}

}
