package com.yigitucun.warden.passkey;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TotpService;
import com.yigitucun.warden.mfa.application.TotpSetupData;
import com.yigitucun.warden.passkey.application.PasskeyRegistrationStart;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.passkey.domain.UserPasskey;
import com.yigitucun.warden.passkey.infrastructure.UserPasskeyHandleRepository;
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
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
@TestPropertySource(properties = {
		"warden.rate-limit.enabled=true",
		"warden.rate-limit.auth.capacity=30",
		"warden.rate-limit.auth.window=60s"
})
class PasskeyWebIntegrationTest extends AbstractIntegrationTest {

	private static final String DEFAULT_RP_ID = "localhost";
	private static final String DEFAULT_ORIGIN = "http://localhost:8080";
	private static final String ADMIN_PASSWORD = "Admin-Passkey-Password-123!";
	private static final String USER_PASSWORD = "User-Passkey-Password-123!";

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
	private TotpMfaService totpMfaService;

	@Autowired
	private TotpService totpService;

	@Autowired
	private PasskeyService passkeyService;

	@Autowired
	private UserPasskeyHandleRepository handleRepository;

	@Autowired
	private UserSessionService userSessionService;

	@Autowired
	private RealmForwardAuthService forwardAuthService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	@Autowired
	private JsonMapper jsonMapper;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;
	private User bob;

	@BeforeEach
	void setUp() {
		cleanupTables();
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = this.roleService.getOrCreate(this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = this.userService.findByUsername(this.masterRealm.id(), "admin")
				.orElseGet(() -> this.userService.create(
						this.masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		this.userService.unlock(this.masterRealm.id(), admin.id());
		this.credentialService.setPassword(this.masterRealm.id(), admin.id(), ADMIN_PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), admin.id(), adminRole.id());

		String suffix = UUID.randomUUID().toString().substring(0, 8);
		this.acmeRealm = this.realmService.create("pkweb-acme-" + suffix, "Acme Web");
		this.globexRealm = this.realmService.create("pkweb-globex-" + suffix, "Globex Web");

		this.alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		this.credentialService.setPassword(this.acmeRealm.id(), this.alice.id(), USER_PASSWORD);

		this.bob = this.userService.create(this.globexRealm.id(), "bob", "bob@globex.test", "Bob", "Jones");
		this.credentialService.setPassword(this.globexRealm.id(), this.bob.id(), USER_PASSWORD);
	}

	@AfterEach
	void tearDown() {
		cleanupTables();
		if (this.acmeRealm != null && this.alice != null) {
			this.userService.findById(this.acmeRealm.id(), this.alice.id())
					.ifPresent(u -> this.userService.delete(this.acmeRealm.id(), u.id()));
		}
		if (this.globexRealm != null && this.bob != null) {
			this.userService.findById(this.globexRealm.id(), this.bob.id())
					.ifPresent(u -> this.userService.delete(this.globexRealm.id(), u.id()));
		}
		if (this.acmeRealm != null) {
			this.realmService.findById(this.acmeRealm.id()).ifPresent(r -> this.realmService.delete(r.id()));
		}
		if (this.globexRealm != null) {
			this.realmService.findById(this.globexRealm.id()).ifPresent(r -> this.realmService.delete(r.id()));
		}
	}

	@Test
	void fullHttpFlowRegisterRenameLogoutPasskeyLoginWithForwardAuthAndAudit() throws Exception {
		this.forwardAuthService.save(this.acmeRealm.id(), true, List.of("app.acme.test"));
		TestSoftwareAuthenticator authenticator = new TestSoftwareAuthenticator();

		// 1. Form login as alice
		Cookie sessionCookie = formLogin(this.acmeRealm.name(), "alice", USER_PASSWORD);

		// 2. Request registration options
		MvcResult optionsResult = this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/account/passkeys/options")
								.cookie(sessionCookie)
								.with(csrf()))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.rp.id").value(DEFAULT_RP_ID))
				.andExpect(jsonPath("$.attestation").value("none"))
				.andReturn();
		JsonNode optionsJson = this.jsonMapper.readTree(optionsResult.getResponse().getContentAsString());
		String regChallenge = optionsJson.get("challenge").asString();

		// 3. Complete registration
		String regCredJson = authenticator.createRegistrationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, regChallenge, true);
		String regPayload = this.jsonMapper.writeValueAsString(Map.of(
				"credential", this.jsonMapper.readTree(regCredJson),
				"label", "Work Laptop"
		));
		MvcResult regResult = this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/account/passkeys")
								.cookie(sessionCookie)
								.with(csrf())
								.contentType(MediaType.APPLICATION_JSON)
								.content(regPayload))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.label").value("Work Laptop"))
				.andReturn();
		UUID passkeyId = UUID.fromString(
				this.jsonMapper.readTree(regResult.getResponse().getContentAsString()).get("id").asString());

		// 4. Rename passkey
		this.mockMvc.perform(
						patch("/realms/" + this.acmeRealm.name() + "/account/passkeys/" + passkeyId)
								.cookie(sessionCookie)
								.with(csrf())
								.contentType(MediaType.APPLICATION_JSON)
								.content("{\"label\":\"MacBook Pro\"}"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.label").value("MacBook Pro"));

		// 5. Logout
		this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/logout")
								.cookie(sessionCookie)
								.with(csrf()))
				.andExpect(status().is3xxRedirection());

		// 6. Anonymous passkey login options
		MvcResult loginOptionsResult = this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/login/passkey/options")
								.with(csrf()))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.rpId").value(DEFAULT_RP_ID))
				.andReturn();
		Cookie loginSessionCookie = extractSessionCookie(loginOptionsResult);
		String loginChallenge = this.jsonMapper
				.readTree(loginOptionsResult.getResponse().getContentAsString())
				.get("challenge")
				.asString();

		byte[] storedHandle = this.handleRepository
				.findByRealmIdAndUserId(this.acmeRealm.id(), this.alice.id())
				.orElseThrow()
				.userHandle();
		String assertionJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, loginChallenge, storedHandle, true, 1L);

		// 7. Verify passkey with Forward Auth rd parameter
		MvcResult verifyResult = this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/login/passkey/verify")
								.param("rd", "https://app.acme.test/dashboard")
								.cookie(loginSessionCookie)
								.with(csrf())
								.contentType(MediaType.APPLICATION_JSON)
								.content(assertionJson))
				.andExpect(status().isOk())
				.andExpect(authenticated().withUsername("alice"))
				.andExpect(jsonPath("$.status").value("AUTHENTICATED"))
				.andExpect(jsonPath("$.redirectUrl").value("https://app.acme.test/dashboard"))
				.andExpect(jsonPath("$.uvVerified").value(true))
				.andReturn();

		Cookie authenticatedCookie = extractSessionCookie(verifyResult);
		assertThat(authenticatedCookie).isNotNull();
		assertThat(authenticatedCookie.getValue()).isNotEqualTo(loginSessionCookie.getValue());

		// Authenticated session accesses account page
		this.mockMvc.perform(
						get("/realms/" + this.acmeRealm.name() + "/account")
								.cookie(authenticatedCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("alice")));

		// User session recorded
		assertThat(this.userSessionService.findActiveByUser(this.acmeRealm.id(), this.alice.id())).isNotEmpty();

		// Audit logs recorded
		List<String> actions = this.auditLogService.findPageByRealm(this.acmeRealm.id(), null, 0, 20).items()
				.stream()
				.map(AuditLog::action)
				.toList();
		assertThat(actions).contains(
				AuditAction.PASSKEY_REGISTERED.name(),
				AuditAction.PASSKEY_LOGIN_SUCCESS.name()
		);
	}

	@Test
	void uvTrueSkipsTotpAndBypassesMfaEnforcementFilter() throws Exception {
		// Case 1: User WITH TOTP enabled skips TOTP step when uv=true
		TestSoftwareAuthenticator auth1 = new TestSoftwareAuthenticator();
		registerPasskeyDirectly(this.acmeRealm, this.alice, auth1, true, "Key 1");
		enableTotp(this.acmeRealm, this.alice);

		MvcResult verifyWithTotp = performPasskeyLogin(this.acmeRealm.name(), this.acmeRealm.id(), this.alice.id(), auth1, true, 1L);
		assertThat(verifyWithTotp.getResponse().getStatus()).isEqualTo(200);
		JsonNode body1 = this.jsonMapper.readTree(verifyWithTotp.getResponse().getContentAsString());
		assertThat(body1.get("status").asString()).isEqualTo("AUTHENTICATED");
		assertThat(body1.get("uvVerified").asBoolean()).isTrue();
		assertThat(body1.get("redirectUrl").asString()).doesNotContain("/login/mfa");

		// Case 2: mfaRequired=true and user WITHOUT TOTP is NOT blocked by MfaEnforcementFilter when uv=true
		this.totpMfaService.disableMfa(this.acmeRealm.id(), this.alice.id());
		enableMfaRequired(this.acmeRealm);

		MvcResult verifyNoTotpMfaReq = performPasskeyLogin(this.acmeRealm.name(), this.acmeRealm.id(), this.alice.id(), auth1, true, 2L);
		assertThat(verifyNoTotpMfaReq.getResponse().getStatus()).isEqualTo(200);
		JsonNode body2 = this.jsonMapper.readTree(verifyNoTotpMfaReq.getResponse().getContentAsString());
		assertThat(body2.get("status").asString()).isEqualTo("AUTHENTICATED");
		assertThat(body2.get("uvVerified").asBoolean()).isTrue();

		Cookie authedCookie = extractSessionCookie(verifyNoTotpMfaReq);
		this.mockMvc.perform(
						get("/realms/" + this.acmeRealm.name() + "/account")
								.cookie(authedCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("alice")));
	}

	@Test
	void uvFalseRoutesTotpUserToMfaChallengeAndEnforcesEnrollmentWhenMfaRequired() throws Exception {
		TestSoftwareAuthenticator authenticator = new TestSoftwareAuthenticator();
		registerPasskeyDirectly(this.acmeRealm, this.alice, authenticator, false, "Security Key");

		// Case 1: User WITH TOTP enabled -> routed to /login/mfa and NOT authenticated yet
		enableTotp(this.acmeRealm, this.alice);

		MvcResult verifyTotp = performPasskeyLogin(this.acmeRealm.name(), this.acmeRealm.id(), this.alice.id(), authenticator, false, 1L);
		assertThat(verifyTotp.getResponse().getStatus()).isEqualTo(200);
		JsonNode body1 = this.jsonMapper.readTree(verifyTotp.getResponse().getContentAsString());
		assertThat(body1.get("status").asString()).isEqualTo("MFA_REQUIRED");
		assertThat(body1.get("redirectUrl").asString()).isEqualTo("/realms/" + this.acmeRealm.name() + "/login/mfa");
		assertThat(body1.get("uvVerified").asBoolean()).isFalse();

		Cookie pendingCookie = extractSessionCookie(verifyTotp);
		// Pending MFA session must NOT be able to access /account/passkeys/options
		this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/account/passkeys/options")
								.cookie(pendingCookie)
								.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());

		// Case 2: User WITHOUT TOTP when mfaRequired becomes true after options (simulating preferred UV=false)
		// Start options while mfaRequired=false, then enable mfaRequired before verify completes
		this.totpMfaService.disableMfa(this.acmeRealm.id(), this.alice.id());
		MvcResult optRes = this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/login/passkey/options")
								.with(csrf()))
				.andExpect(status().isOk())
				.andReturn();
		Cookie optCookie = extractSessionCookie(optRes);
		String challenge = this.jsonMapper.readTree(optRes.getResponse().getContentAsString()).get("challenge").asString();

		enableMfaRequired(this.acmeRealm);

		byte[] storedHandle = this.handleRepository.findByRealmIdAndUserId(this.acmeRealm.id(), this.alice.id())
				.orElseThrow()
				.userHandle();
		String assertionJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, challenge, storedHandle, false, 2L);

		MvcResult verifyEnroll = this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/login/passkey/verify")
								.cookie(optCookie)
								.with(csrf())
								.contentType(MediaType.APPLICATION_JSON)
								.content(assertionJson))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("MFA_ENROLLMENT_REQUIRED"))
				.andExpect(jsonPath("$.redirectUrl")
						.value("/realms/" + this.acmeRealm.name() + "/account/security?mfaRequired"))
				.andExpect(jsonPath("$.uvVerified").value(false))
				.andReturn();

		// MfaEnforcementFilter redirects protected account paths to mandatory enrollment
		Cookie enrollCookie = extractSessionCookie(verifyEnroll);
		this.mockMvc.perform(
						get("/realms/" + this.acmeRealm.name() + "/account")
								.cookie(enrollCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/account/security?mfaRequired"));
	}

	@Test
	void rejectsChallengeReplayAndCrossRealmAccessAndDisabledPasskeys() throws Exception {
		TestSoftwareAuthenticator aliceAuth = new TestSoftwareAuthenticator();
		UserPasskey aliceKey = registerPasskeyDirectly(this.acmeRealm, this.alice, aliceAuth, true, "Alice Key");
		TestSoftwareAuthenticator bobAuth = new TestSoftwareAuthenticator();
		UserPasskey bobKey = registerPasskeyDirectly(this.globexRealm, this.bob, bobAuth, true, "Bob Key");

		// 1. Challenge replay rejected
		MvcResult optRes = this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/login/passkey/options")
								.with(csrf()))
				.andExpect(status().isOk())
				.andReturn();
		Cookie sessionCookie = extractSessionCookie(optRes);
		String challenge = this.jsonMapper.readTree(optRes.getResponse().getContentAsString()).get("challenge").asString();
		byte[] aliceHandle = this.handleRepository.findByRealmIdAndUserId(this.acmeRealm.id(), this.alice.id())
				.orElseThrow()
				.userHandle();
		String assertionJson = aliceAuth.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, challenge, aliceHandle, true, 1L);

		this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/login/passkey/verify")
								.cookie(sessionCookie)
								.with(csrf())
								.contentType(MediaType.APPLICATION_JSON)
								.content(assertionJson))
				.andExpect(status().isOk());

		// Second verify with same challenge/session -> 401
		this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/login/passkey/verify")
								.cookie(sessionCookie)
								.with(csrf())
								.contentType(MediaType.APPLICATION_JSON)
								.content(assertionJson))
				.andExpect(status().isUnauthorized());

		// 2. Cross-realm credential login rejected (Alice's credential in Globex)
		MvcResult globexOptRes = this.mockMvc.perform(
						post("/realms/" + this.globexRealm.name() + "/login/passkey/options")
								.with(csrf()))
				.andExpect(status().isOk())
				.andReturn();
		Cookie globexCookie = extractSessionCookie(globexOptRes);
		String globexChallenge = this.jsonMapper
				.readTree(globexOptRes.getResponse().getContentAsString())
				.get("challenge")
				.asString();
		String crossRealmAssertion = aliceAuth.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, globexChallenge, aliceHandle, true, 2L);

		this.mockMvc.perform(
						post("/realms/" + this.globexRealm.name() + "/login/passkey/verify")
								.cookie(globexCookie)
								.with(csrf())
								.contentType(MediaType.APPLICATION_JSON)
								.content(crossRealmAssertion))
				.andExpect(status().isUnauthorized());

		List<String> globexActions = this.auditLogService.findPageByRealm(this.globexRealm.id(), null, 0, 10)
				.items()
				.stream()
				.map(AuditLog::action)
				.toList();
		assertThat(globexActions).contains(AuditAction.PASSKEY_LOGIN_FAILED.name());

		// 3. Cross-realm delete rejected (Alice cannot delete Bob's passkey)
		Cookie aliceSession = formLogin(this.acmeRealm.name(), "alice", USER_PASSWORD);
		this.mockMvc.perform(
						delete("/realms/" + this.globexRealm.name() + "/account/passkeys/" + bobKey.id())
								.cookie(aliceSession)
								.with(csrf()))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(
						delete("/realms/" + this.acmeRealm.name() + "/account/passkeys/" + bobKey.id())
								.cookie(aliceSession)
								.with(csrf()))
				.andExpect(status().isNotFound());

		// 4. Last passkey protection returns 409 when mfaRequired=true and TOTP not enabled
		enableMfaRequired(this.acmeRealm);
		MvcResult uvLogin = performPasskeyLogin(
				this.acmeRealm.name(), this.acmeRealm.id(), this.alice.id(), aliceAuth, true, 3L);
		Cookie aliceUvSession = extractSessionCookie(uvLogin);
		this.mockMvc.perform(
						delete("/realms/" + this.acmeRealm.name() + "/account/passkeys/" + aliceKey.id())
								.cookie(aliceUvSession)
								.with(csrf()))
				.andExpect(status().isConflict());

		// 5. passkeys_enabled=false rejects options & verify with 403
		this.realmService.updateSecurityPolicy(
				this.acmeRealm.id(),
				this.acmeRealm.passwordMinLength(),
				this.acmeRealm.passwordRequireUppercase(),
				this.acmeRealm.passwordRequireLowercase(),
				this.acmeRealm.passwordRequireDigit(),
				this.acmeRealm.passwordRequireSpecial(),
				this.acmeRealm.bruteForceEnabled(),
				this.acmeRealm.maxLoginFailures(),
				this.acmeRealm.lockoutDurationSeconds(),
				false,
				false
		);
		this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/login/passkey/options")
								.with(csrf()))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/login/passkey/verify")
								.with(csrf())
								.contentType(MediaType.APPLICATION_JSON)
								.content("{}"))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/account/passkeys/options")
								.cookie(aliceSession)
								.with(csrf()))
				.andExpect(status().isForbidden());
	}

	@Test
	void enforcesCsrfRateLimitingAndAdminDeletion() throws Exception {
		TestSoftwareAuthenticator authenticator = new TestSoftwareAuthenticator();
		UserPasskey aliceKey = registerPasskeyDirectly(this.acmeRealm, this.alice, authenticator, true, "Admin Target");

		// 1. Missing CSRF -> 403 on login, account, and admin endpoints
		this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login/passkey/options"))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/login/passkey/verify")
								.contentType(MediaType.APPLICATION_JSON)
								.content("{}"))
				.andExpect(status().isForbidden());

		Cookie aliceSession = formLogin(this.acmeRealm.name(), "alice", USER_PASSWORD);
		this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/account/passkeys/options")
								.cookie(aliceSession))
				.andExpect(status().isForbidden());

		// Non-admin user cannot call admin delete
		this.mockMvc.perform(
						delete("/admin/realms/" + this.acmeRealm.name()
								+ "/users/" + this.alice.id() + "/passkeys/" + aliceKey.id())
								.cookie(aliceSession)
								.with(csrf()))
				.andExpect(status().isForbidden());

		// Master admin without CSRF -> 403
		Cookie adminSession = formLogin(Realm.MASTER_NAME, "admin", ADMIN_PASSWORD);
		this.mockMvc.perform(
						delete("/admin/realms/" + this.acmeRealm.name()
								+ "/users/" + this.alice.id() + "/passkeys/" + aliceKey.id())
								.cookie(adminSession))
				.andExpect(status().isForbidden());

		// Master admin with CSRF -> 204 + PASSKEY_REMOVED_BY_ADMIN audit
		this.mockMvc.perform(
						delete("/admin/realms/" + this.acmeRealm.name()
								+ "/users/" + this.alice.id() + "/passkeys/" + aliceKey.id())
								.cookie(adminSession)
								.with(csrf()))
				.andExpect(status().isNoContent());

		assertThat(this.passkeyService.listPasskeys(this.acmeRealm.id(), this.alice.id())).isEmpty();
		List<String> actions = this.auditLogService.findPageByRealm(this.acmeRealm.id(), null, 0, 10).items()
				.stream()
				.map(AuditLog::action)
				.toList();
		assertThat(actions).contains(AuditAction.PASSKEY_REMOVED_BY_ADMIN.name());

		// 2. RateLimitingFilter enforces 429 on /login/passkey/options and /login/passkey/verify
		String isolatedIp = "198.51.100." + (10 + Math.abs(this.acmeRealm.id().hashCode() % 200));
		for (int i = 0; i < 30; i++) {
			String path = (i % 2 == 0)
					? "/realms/" + this.acmeRealm.name() + "/login/passkey/options"
					: "/realms/" + this.acmeRealm.name() + "/login/passkey/verify";
			this.mockMvc.perform(
							post(path)
									.with(csrf())
									.with(req -> {
										req.setRemoteAddr(isolatedIp);
										return req;
									})
									.contentType(MediaType.APPLICATION_JSON)
									.content("{}"))
					.andExpect(result -> assertThat(result.getResponse().getStatus()).isNotEqualTo(429));
		}

		// 31st request from same IP hits 429 on both options and verify
		this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/login/passkey/options")
								.with(csrf())
								.with(req -> {
									req.setRemoteAddr(isolatedIp);
									return req;
								}))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().exists("Retry-After"));

		this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/login/passkey/verify")
								.with(csrf())
								.with(req -> {
									req.setRemoteAddr(isolatedIp);
									return req;
								})
								.contentType(MediaType.APPLICATION_JSON)
								.content("{}"))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().exists("Retry-After"));
	}

	@Test
	void rendersPasskeyUiOnLoginAccountAndAdminPages() throws Exception {
		this.forwardAuthService.save(this.acmeRealm.id(), true, List.of("app.acme.test"));
		TestSoftwareAuthenticator authenticator = new TestSoftwareAuthenticator();
		UserPasskey aliceKey = registerPasskeyDirectly(this.acmeRealm, this.alice, authenticator, true, "MacBook Pro");

		// 1. Login page when passkeysEnabled=true shows button, CSRF meta, passkeys.js, and Forward Auth rd
		this.mockMvc.perform(
						get("/realms/" + this.acmeRealm.name() + "/login")
								.param("rd", "https://app.acme.test/app"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data-passkey-login")))
				.andExpect(content().string(containsString("/js/passkeys.js")))
				.andExpect(content().string(containsString("name=\"_csrf\"")))
				.andExpect(content().string(containsString("data-forward-auth-rd=\"https://app.acme.test/app\"")));

		// 2. Account security page renders passkey list, label, CSRF meta, and passkeys.js
		Cookie aliceSession = formLogin(this.acmeRealm.name(), "alice", USER_PASSWORD);
		this.mockMvc.perform(
						get("/realms/" + this.acmeRealm.name() + "/account/security")
								.cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"account-passkeys-section\"")))
				.andExpect(content().string(containsString("MacBook Pro")))
				.andExpect(content().string(containsString("name=\"_csrf\"")))
				.andExpect(content().string(containsString("name=\"_csrf_header\"")))
				.andExpect(content().string(containsString("/js/passkeys.js")));

		// 3. Admin user detail security tab shows passkey list, remove button, and redesigned password card
		Cookie adminSession = formLogin(Realm.MASTER_NAME, "admin", ADMIN_PASSWORD);
		this.mockMvc.perform(
						get("/admin/realms/" + this.acmeRealm.name() + "/users/" + this.alice.id())
								.param("tab", "security")
								.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"user-passkeys-section\"")))
				.andExpect(content().string(containsString("MacBook Pro")))
				.andExpect(content().string(containsString(
						"/admin/realms/" + this.acmeRealm.name() + "/users/" + this.alice.id() + "/passkeys/" + aliceKey.id())))
				.andExpect(content().string(containsString("data-password-toggle=\"user-new-password\"")))
				.andExpect(content().string(containsString("data-password-toggle=\"user-confirm-new-password\"")))
				.andExpect(content().string(containsString("Passwords are stored using Argon2.")));

		// 4. Admin realm detail shows passkeysEnabled toggle and updates realm policy
		this.mockMvc.perform(
						get("/admin/realms/" + this.acmeRealm.name())
								.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("name=\"passkeysEnabled\"")));

		this.mockMvc.perform(
						post("/admin/realms/" + this.acmeRealm.name() + "/security-policy")
								.cookie(adminSession)
								.with(csrf())
								.param("passwordMinLength", "8")
								.param("bruteForceEnabled", "true")
								.param("maxLoginFailures", "5")
								.param("lockoutDurationSeconds", "900"))
				.andExpect(status().is3xxRedirection());

		assertThat(this.realmService.getById(this.acmeRealm.id()).passkeysEnabled()).isFalse();

		// 5. Login page when passkeysEnabled=false hides passkey button and passkeys.js
		this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("data-passkey-login"))))
				.andExpect(content().string(not(containsString("/js/passkeys.js"))));
	}

	@Test
	void ignoresDevToolsAndBackgroundRequestsInSavedRequestCache() throws Exception {
		// 1. Unauthenticated DevTools request should NOT be saved as login redirect target
		MvcResult devToolsRes = this.mockMvc.perform(
						get("/.well-known/appspecific/com.chrome.devtools.json")
								.header("Accept", "application/json"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie anonCookie = extractSessionCookie(devToolsRes);

		// Login with that session -> must redirect to "/" and NOT "/.well-known/..."
		var loginBuilder = post("/realms/" + this.acmeRealm.name() + "/login")
				.param("username", "alice")
				.param("password", USER_PASSWORD)
				.with(csrf());
		if (anonCookie != null) {
			loginBuilder.cookie(anonCookie);
		}
		this.mockMvc.perform(loginBuilder)
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/account"));

		// 2. Unauthenticated HX-Request returns HX-Redirect for full-page reload and should NOT be saved either
		MvcResult htmxRes = this.mockMvc.perform(
						get("/realms/" + this.acmeRealm.name() + "/account/sessions")
								.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Redirect", "/realms/" + this.acmeRealm.name() + "/login"))
				.andReturn();
		Cookie htmxCookie = extractSessionCookie(htmxRes);
		var loginAfterHtmx = post("/realms/" + this.acmeRealm.name() + "/login")
				.param("username", "alice")
				.param("password", USER_PASSWORD)
				.with(csrf());
		if (htmxCookie != null) {
			loginAfterHtmx.cookie(htmxCookie);
		}
		this.mockMvc.perform(loginAfterHtmx)
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/account"));

		// 3. Normal HTML browser navigation IS saved and restored after login
		MvcResult navRes = this.mockMvc.perform(
						get("/realms/" + this.acmeRealm.name() + "/account/sessions")
								.header("Accept", "text/html"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie navCookie = extractSessionCookie(navRes);
		assertThat(navCookie).isNotNull();
		MvcResult loginAfterNav = this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/login")
								.cookie(navCookie)
								.param("username", "alice")
								.param("password", USER_PASSWORD)
								.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(loginAfterNav.getResponse().getRedirectedUrl())
				.contains("/realms/" + this.acmeRealm.name() + "/account/sessions");
	}

	@Test
	void rendersAdminAccountSecurityLinkForSessionRealmAndAccountNavigationTabs() throws Exception {
		// Master admin managing acmeRealm must get Account & Security link pointing to master (session realm)
		Cookie adminSession = formLogin(Realm.MASTER_NAME, "admin", ADMIN_PASSWORD);
		this.mockMvc.perform(
						get("/admin")
								.param("realm", this.acmeRealm.name())
								.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("href=\"/realms/" + Realm.MASTER_NAME + "/account\"")))
				.andExpect(content().string(not(containsString("href=\"/realms/" + this.acmeRealm.name() + "/account\""))));

		// Account pages render a single unified underline tab bar (General | Login Sessions | Connected Applications | Security)
		Cookie aliceSession = formLogin(this.acmeRealm.name(), "alice", USER_PASSWORD);
		String realmPrefix = "/realms/" + this.acmeRealm.name() + "/account";

		for (String path : List.of(
				realmPrefix + "?tab=general",
				realmPrefix + "?tab=sessions",
				realmPrefix + "?tab=apps",
				realmPrefix + "/security",
				realmPrefix + "/sessions"
		)) {
			String html = this.mockMvc.perform(get(path).cookie(aliceSession))
					.andExpect(status().isOk())
					.andReturn()
					.getResponse()
					.getContentAsString();
			// Single Account navigation bar (no duplicate pill bar)
			assertThat(html.split("aria-label=\"Account navigation\"", -1)).hasSize(2);
			int generalIdx = html.indexOf("href=\"" + realmPrefix + "?tab=general\"");
			int sessionsIdx = html.indexOf("href=\"" + realmPrefix + "?tab=sessions\"");
			int appsIdx = html.indexOf("href=\"" + realmPrefix + "?tab=apps\"");
			int securityIdx = html.indexOf("href=\"" + realmPrefix + "/security\"");
			assertThat(generalIdx).isPositive();
			assertThat(sessionsIdx).isGreaterThan(generalIdx);
			assertThat(appsIdx).isGreaterThan(sessionsIdx);
			assertThat(securityIdx).isGreaterThan(appsIdx);
		}

		// General tab has no duplicate Password or MFA card, shows Notice banner when TOTP is disabled
		this.mockMvc.perform(get(realmPrefix + "?tab=general").cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("id=\"account-password-form\""))))
				.andExpect(content().string(not(containsString("Not enrolled"))))
				.andExpect(content().string(containsString("Notice!")))
				.andExpect(content().string(containsString("Set up MFA")));

		// Security tab hosts TOTP (Disabled), Passkeys, and Password card + updated subtitle
		this.mockMvc.perform(get(realmPrefix + "/security").cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"account-mfa-section\"")))
				.andExpect(content().string(containsString("Disabled")))
				.andExpect(content().string(containsString("id=\"account-passkeys-section\"")))
				.andExpect(content().string(containsString("id=\"account-password-form\"")))
				.andExpect(content().string(containsString("aria-current=\"page\"")))
				.andExpect(content().string(containsString("TOTP")))
				.andExpect(content().string(containsString("passkeys")));

		// Once TOTP is enabled: General hides Notice banner and Security shows Enabled
		enableTotp(this.acmeRealm, this.alice);
		this.mockMvc.perform(get(realmPrefix + "?tab=general").cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("Notice!"))))
				.andExpect(content().string(not(containsString("Set up MFA"))));

		this.mockMvc.perform(get(realmPrefix + "/security").cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"account-mfa-section\"")))
				.andExpect(content().string(containsString("Enabled")));
	}

	private MvcResult performPasskeyLogin(
			String realmName,
			UUID realmId,
			UUID userId,
			TestSoftwareAuthenticator authenticator,
			boolean uv,
			long signCount
	) throws Exception {
		MvcResult optRes = this.mockMvc.perform(
						post("/realms/" + realmName + "/login/passkey/options")
								.with(csrf()))
				.andExpect(status().isOk())
				.andReturn();
		Cookie optCookie = extractSessionCookie(optRes);
		String challenge = this.jsonMapper.readTree(optRes.getResponse().getContentAsString()).get("challenge").asString();
		byte[] storedHandle = this.handleRepository.findByRealmIdAndUserId(realmId, userId)
				.orElseThrow()
				.userHandle();
		String assertionJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, challenge, storedHandle, uv, signCount);
		return this.mockMvc.perform(
						post("/realms/" + realmName + "/login/passkey/verify")
								.cookie(optCookie)
								.with(csrf())
								.contentType(MediaType.APPLICATION_JSON)
								.content(assertionJson))
				.andReturn();
	}

	@Test
	void enforcesEmailVerificationAfterPasskeyAssertionVerification() throws Exception {
		TestSoftwareAuthenticator authenticator = new TestSoftwareAuthenticator();
		registerPasskeyDirectly(this.acmeRealm, this.alice, authenticator, true, "Email Verify Key");
		assertThat(this.alice.emailVerified()).isFalse();

		// 1. requireEmailVerification=false + unverified user -> normal login succeeds
		this.realmService.updateSelfServiceSettings(this.acmeRealm.id(), false, false, true);
		MvcResult allowedWhenNotRequired = performPasskeyLogin(
				this.acmeRealm.name(), this.acmeRealm.id(), this.alice.id(), authenticator, true, 1L);
		assertThat(allowedWhenNotRequired.getResponse().getStatus()).isEqualTo(200);
		JsonNode allowedBody = this.jsonMapper.readTree(allowedWhenNotRequired.getResponse().getContentAsString());
		assertThat(allowedBody.get("status").asString()).isEqualTo("AUTHENTICATED");
		assertThat(allowedBody.get("redirectUrl").asString())
				.isEqualTo("/realms/" + this.acmeRealm.name() + "/account");

		// 2. requireEmailVerification=true + unverified user -> login rejected after assertion, no session, audit logged
		this.realmService.updateSelfServiceSettings(this.acmeRealm.id(), false, true, true);
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();

		MvcResult optRes = this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/login/passkey/options")
								.with(csrf()))
				.andExpect(status().isOk())
				.andReturn();
		Cookie optCookie = extractSessionCookie(optRes);
		String challenge = this.jsonMapper.readTree(optRes.getResponse().getContentAsString()).get("challenge").asString();
		byte[] storedHandle = this.handleRepository.findByRealmIdAndUserId(this.acmeRealm.id(), this.alice.id())
				.orElseThrow()
				.userHandle();
		String assertionJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, challenge, storedHandle, true, 2L);

		String expectedRedirect = "/realms/" + this.acmeRealm.name() + "/login?error=email_unverified";
		this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/login/passkey/verify")
								.cookie(optCookie)
								.with(csrf())
								.contentType(MediaType.APPLICATION_JSON)
								.content(assertionJson))
				.andExpect(status().isForbidden())
				.andExpect(unauthenticated())
				.andExpect(jsonPath("$.message").value("Email not verified"))
				.andExpect(jsonPath("$.redirectUrl").value(expectedRedirect));

		assertThat(this.userSessionService.findActiveByUser(this.acmeRealm.id(), this.alice.id())).isEmpty();

		List<AuditLog> failedPasskeyLogs = this.auditLogService
				.findPageByRealm(this.acmeRealm.id(), AuditAction.PASSKEY_LOGIN_FAILED.name(), 0, 10)
				.items();
		assertThat(failedPasskeyLogs).hasSize(1);
		assertThat(failedPasskeyLogs.getFirst().actorUserId()).isEqualTo(this.alice.id());
		assertThat(failedPasskeyLogs.getFirst().details()).isEqualTo("Email not verified");

		this.mockMvc.perform(get(expectedRedirect))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Please verify your email address before signing in.")));

		// 3. requireEmailVerification=true + verified user -> normal login succeeds
		this.userService.setEmailVerified(this.acmeRealm.id(), this.alice.id(), true);
		MvcResult allowedWhenVerified = performPasskeyLogin(
				this.acmeRealm.name(), this.acmeRealm.id(), this.alice.id(), authenticator, true, 3L);
		assertThat(allowedWhenVerified.getResponse().getStatus()).isEqualTo(200);
		JsonNode verifiedBody = this.jsonMapper.readTree(allowedWhenVerified.getResponse().getContentAsString());
		assertThat(verifiedBody.get("status").asString()).isEqualTo("AUTHENTICATED");
		assertThat(verifiedBody.get("redirectUrl").asString())
				.isEqualTo("/realms/" + this.acmeRealm.name() + "/account");
		assertThat(this.userSessionService.findActiveByUser(this.acmeRealm.id(), this.alice.id())).hasSize(1);
	}

	private Cookie formLogin(String realmName, String username, String password) throws Exception {
		MvcResult result = this.mockMvc.perform(
						post("/realms/" + realmName + "/login")
								.param("username", username)
								.param("password", password)
								.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated().withUsername(username))
				.andReturn();
		Cookie cookie = extractSessionCookie(result);
		assertThat(cookie).isNotNull();
		return cookie;
	}

	private UserPasskey registerPasskeyDirectly(
			Realm realm,
			User user,
			TestSoftwareAuthenticator authenticator,
			boolean uv,
			String label
	) {
		PasskeyRegistrationStart start = this.passkeyService.beginRegistration(realm, user);
		String regJson = authenticator.createRegistrationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, start.challengeBase64Url(), uv);
		return this.passkeyService.completeRegistration(realm, user, start.pendingChallenge(), regJson, label);
	}

	private void enableTotp(Realm realm, User user) {
		TotpSetupData setup = this.totpMfaService.beginEnrollment(realm, user);
		String code = this.totpService.generateCurrentCode(setup.base32Secret(), Instant.now());
		this.totpMfaService.confirmEnrollment(realm.id(), user.id(), code);
	}

	private void enableMfaRequired(Realm realm) {
		this.realmService.updateSecurityPolicy(
				realm.id(),
				realm.passwordMinLength(),
				realm.passwordRequireUppercase(),
				realm.passwordRequireLowercase(),
				realm.passwordRequireDigit(),
				realm.passwordRequireSpecial(),
				realm.bruteForceEnabled(),
				realm.maxLoginFailures(),
				realm.lockoutDurationSeconds(),
				true,
				realm.passkeysEnabled()
		);
	}

	private static Cookie extractSessionCookie(MvcResult result) {
		Cookie cookie = result.getResponse().getCookie("SESSION");
		if (cookie != null) {
			return cookie;
		}
		if (result.getRequest().getSession(false) instanceof MockHttpSession mockSession) {
			return new Cookie("SESSION", mockSession.getId());
		}
		return null;
	}

	private void cleanupTables() {
		this.jdbcClient.sql("DELETE FROM user_passkeys").update();
		this.jdbcClient.sql("DELETE FROM user_passkey_handles").update();
		this.jdbcClient.sql("DELETE FROM user_recovery_codes").update();
		this.jdbcClient.sql("DELETE FROM user_totp_credentials").update();
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
	}

}
