package com.yigitucun.warden.mfa;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TotpService;
import com.yigitucun.warden.mfa.application.TotpSetupData;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.mfa.domain.UserTrustedDevice;
import com.yigitucun.warden.passkey.TestSoftwareAuthenticator;
import com.yigitucun.warden.passkey.application.PasskeyRegistrationStart;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.passkey.domain.UserPasskey;
import com.yigitucun.warden.realmconfig.application.RealmConfigDocument;
import com.yigitucun.warden.realmconfig.application.RealmExportFormat;
import com.yigitucun.warden.realmconfig.application.RealmExportService;
import com.yigitucun.warden.realmconfig.application.RealmImportService;
import com.yigitucun.warden.realmconfig.application.RealmImportStrategy;
import com.yigitucun.warden.realm.application.RealmService;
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
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class TrustedDeviceAndConditionalMfaIntegrationTest extends AbstractIntegrationTest {

	private static final String DEFAULT_RP_ID = "localhost";
	private static final String DEFAULT_ORIGIN = "http://localhost:8080";
	private static final String ADMIN_PASSWORD = "Admin-Slice4-Password-123!";
	private static final String USER_PASSWORD = "User-Slice4-Password-123!";
	private static final String NEW_PASSWORD = "User-Slice4-NewPass-456!";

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
	private TrustedDeviceService trustedDeviceService;

	@Autowired
	private PasskeyService passkeyService;

	@Autowired
	private DataRetentionService dataRetentionService;

	@Autowired
	private RealmExportService realmExportService;

	@Autowired
	private RealmImportService realmImportService;

	@Autowired
	private OAuth2ClientService oauth2ClientService;

	@Autowired
	private JdbcClient jdbcClient;

	@Autowired
	private JsonMapper jsonMapper;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User adminUser;
	private User alice;
	private User bob;
	private User globexUser;
	private String aliceSecret;
	private String bobSecret;

	@BeforeEach
	void setUp() {
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		adminUser = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		userService.unlock(masterRealm.id(), adminUser.id());
		credentialService.setPassword(masterRealm.id(), adminUser.id(), ADMIN_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), adminUser.id(), adminRole.id());

		acmeRealm = realmService.create("acme-td", "Acme TD");
		acmeRealm = realmService.updateMfaSettings(acmeRealm.id(), true, true, true, true, 14, MfaPolicy.NEVER);
		globexRealm = realmService.create("globex-td", "Globex TD");
		globexRealm = realmService.updateMfaSettings(globexRealm.id(), true, true, false, true, 14, MfaPolicy.NEVER);

		alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		credentialService.setPassword(acmeRealm.id(), alice.id(), USER_PASSWORD);
		aliceSecret = enrollTotp(acmeRealm, alice);

		bob = userService.create(acmeRealm.id(), "bob", "bob@acme.test", "Bob", "Jones");
		credentialService.setPassword(acmeRealm.id(), bob.id(), USER_PASSWORD);
		bobSecret = enrollTotp(acmeRealm, bob);

		globexUser = userService.create(globexRealm.id(), "alice", "alice@globex.test", "Alice", "Globex");
		credentialService.setPassword(globexRealm.id(), globexUser.id(), USER_PASSWORD);
		enrollTotp(globexRealm, globexUser);

		cleanTables();
	}

	@AfterEach
	void tearDown() {
		cleanTables();
		jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		jdbcClient.sql("DELETE FROM oauth2_clients").update();
		jdbcClient.sql("DELETE FROM user_roles").update();
		jdbcClient.sql("DELETE FROM roles").update();
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				jdbcClient.sql("DELETE FROM user_passkeys WHERE realm_id = :r").param("r", realm.id()).update();
				jdbcClient.sql("DELETE FROM user_passkey_handles WHERE realm_id = :r").param("r", realm.id()).update();
				jdbcClient.sql("DELETE FROM user_recovery_codes WHERE realm_id = :r").param("r", realm.id()).update();
				jdbcClient.sql("DELETE FROM user_totp_credentials WHERE realm_id = :r").param("r", realm.id()).update();
				userService.findAllByRealm(realm.id()).forEach(user -> {
					credentialService.deleteAllForUser(realm.id(), user.id());
					userService.delete(realm.id(), user.id());
				});
				realmService.delete(realm.id());
			}
		}
	}

	private void cleanTables() {
		jdbcClient.sql("DELETE FROM user_trusted_devices").update();
		jdbcClient.sql("DELETE FROM user_password_history").update();
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
		jdbcClient.sql("DELETE FROM SPRING_SESSION").update();
	}

	@Test
	void trustedDeviceOptInBypassesMfaOnlyForSameUserAndRealmAndStoresHashOnly() throws Exception {
		// 1. Login as alice -> MFA required
		MvcResult loginResult = mockMvc.perform(post("/realms/acme-td/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD)
						.header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme-td/login/mfa"))
				.andReturn();
		Cookie mfaSession = sessionCookie(loginResult);

		// MFA page renders unchecked trust-device checkbox
		mockMvc.perform(get("/realms/acme-td/login/mfa").cookie(mfaSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Trust this device for 14 days")))
				.andExpect(content().string(containsString("name=\"trustDevice\"")));

		// 2. Verify MFA with trustDevice=true (advance +30s because enrollment already consumed current step)
		String code = totpService.generateCurrentCode(aliceSecret, Instant.now().plusSeconds(30));
		MvcResult verifyResult = mockMvc.perform(post("/realms/acme-td/login/mfa")
						.cookie(mfaSession)
						.with(csrf())
						.param("factor", "totp")
						.param("code", code)
						.param("trustDevice", "true")
						.header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme-td/account"))
				.andExpect(authenticated().withUsername("alice"))
				.andReturn();

		String tdHeader = findSetCookie(verifyResult, "warden_td_acme-td");
		assertThat(tdHeader)
				.isNotNull()
				.contains("warden_td_acme-td=")
				.contains("HttpOnly")
				.contains("SameSite=Lax")
				.contains("Path=/realms/acme-td");
		String rawToken = extractCookieValue(tdHeader, "warden_td_acme-td");
		assertThat(rawToken).isNotBlank();

		// DB stores SHA-256 hash only, never raw token
		List<UserTrustedDevice> devices = trustedDeviceService.listActiveDevices(acmeRealm.id(), alice.id());
		assertThat(devices).hasSize(1);
		assertThat(devices.getFirst().tokenHash())
				.isEqualTo(TrustedDeviceService.hashToken(rawToken))
				.isNotEqualTo(rawToken);
		assertThat(devices.getFirst().deviceLabel()).isEqualTo("Chrome on Windows");
		assertThat(devices.getFirst().toString()).doesNotContain(devices.getFirst().tokenHash()).contains("[REDACTED]");

		Cookie trustedCookie = new Cookie("warden_td_acme-td", rawToken);

		// 3. Subsequent password login as alice in acme-td skips MFA cleanly
		mockMvc.perform(post("/realms/acme-td/login")
						.with(csrf())
						.cookie(trustedCookie)
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme-td/account"))
				.andExpect(authenticated().withUsername("alice"));

		Integer bypassAudits = jdbcClient.sql("""
				SELECT COUNT(*) FROM audit_logs
				WHERE realm_id = :realmId AND actor_user_id = :userId AND action = :action
				""")
				.param("realmId", acmeRealm.id())
				.param("userId", alice.id())
				.param("action", AuditAction.TRUSTED_DEVICE_BYPASSED_MFA.name())
				.query(Integer.class)
				.single();
		assertThat(bypassAudits).isEqualTo(1);

		// 4. Same cookie presented by DIFFERENT user (bob) in same realm MUST NOT bypass MFA and is cleared
		MvcResult bobLogin = mockMvc.perform(post("/realms/acme-td/login")
						.with(csrf())
						.cookie(trustedCookie)
						.param("username", "bob")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme-td/login/mfa"))
				.andExpect(unauthenticated())
				.andReturn();
		assertThat(findSetCookie(bobLogin, "warden_td_acme-td"))
				.isNotNull()
				.contains("warden_td_acme-td=")
				.contains("Max-Age=0");

		// 5. Same cookie presented in DIFFERENT realm (globex-td) MUST NOT bypass MFA
		Cookie wrongRealmCookie = new Cookie("warden_td_globex-td", rawToken);
		mockMvc.perform(post("/realms/globex-td/login")
						.with(csrf())
						.cookie(wrongRealmCookie)
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/globex-td/login/mfa"))
				.andExpect(unauthenticated());
	}

	@Test
	void expiredRevokedOrPasswordChangedTrustedDevicesForceMfaAgain() throws Exception {
		MvcResult loginResult = mockMvc.perform(post("/realms/acme-td/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(redirectedUrl("/realms/acme-td/login/mfa"))
				.andReturn();
		Cookie mfaSession = sessionCookie(loginResult);
		String code = totpService.generateCurrentCode(aliceSecret, Instant.now().plusSeconds(30));
		MvcResult verifyResult = mockMvc.perform(post("/realms/acme-td/login/mfa")
						.cookie(mfaSession)
						.with(csrf())
						.param("factor", "totp")
						.param("code", code)
						.param("trustDevice", "true"))
				.andExpect(redirectedUrl("/realms/acme-td/account"))
				.andReturn();
		String rawToken = extractCookieValue(findSetCookie(verifyResult, "warden_td_acme-td"), "warden_td_acme-td");
		Cookie trustedCookie = new Cookie("warden_td_acme-td", rawToken);
		UserTrustedDevice device = trustedDeviceService.listActiveDevices(acmeRealm.id(), alice.id()).getFirst();

		// A. Expired device forces MFA
		jdbcClient.sql("UPDATE user_trusted_devices SET created_at = :created, expires_at = :expired WHERE id = :id")
				.param("created", Timestamp.from(Instant.now().minus(Duration.ofDays(2))))
				.param("expired", Timestamp.from(Instant.now().minus(Duration.ofMinutes(5))))
				.param("id", device.id())
				.update();
		mockMvc.perform(post("/realms/acme-td/login")
						.with(csrf())
						.cookie(trustedCookie)
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(redirectedUrl("/realms/acme-td/login/mfa"));

		// Restore expiry, then verify bypass & Account Portal listing
		jdbcClient.sql("UPDATE user_trusted_devices SET expires_at = :future WHERE id = :id")
				.param("future", Timestamp.from(Instant.now().plus(Duration.ofDays(10))))
				.param("id", device.id())
				.update();
		MvcResult aliceAuth = mockMvc.perform(post("/realms/acme-td/login")
						.with(csrf())
						.cookie(trustedCookie)
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(redirectedUrl("/realms/acme-td/account"))
				.andReturn();
		Cookie aliceSession = sessionCookie(aliceAuth);

		mockMvc.perform(get("/realms/acme-td/account").param("tab", "sessions").cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Trusted devices")))
				.andExpect(content().string(containsString(device.id().toString())));

		// Bob cannot revoke Alice's trusted device (404)
		MvcResult bobLoginForRevoke = mockMvc.perform(post("/realms/acme-td/login")
						.with(csrf())
						.param("username", "bob")
						.param("password", USER_PASSWORD))
				.andExpect(redirectedUrl("/realms/acme-td/login/mfa"))
				.andReturn();
		MvcResult bobVerifyForRevoke = mockMvc.perform(post("/realms/acme-td/login/mfa")
						.cookie(sessionCookie(bobLoginForRevoke))
						.with(csrf())
						.param("factor", "totp")
						.param("code", totpService.generateCurrentCode(bobSecret, Instant.now().plusSeconds(30))))
				.andExpect(redirectedUrl("/realms/acme-td/account"))
				.andReturn();
		mockMvc.perform(post("/realms/acme-td/account/trusted-devices/" + device.id() + "/revoke")
						.cookie(sessionCookie(bobVerifyForRevoke))
						.with(csrf()))
				.andExpect(status().isNotFound());

		// Alice can revoke her own trusted device
		mockMvc.perform(post("/realms/acme-td/account/trusted-devices/" + device.id() + "/revoke")
						.cookie(aliceSession)
						.with(csrf()))
				.andExpect(status().is3xxRedirection());

		assertThat(trustedDeviceService.listActiveDevices(acmeRealm.id(), alice.id())).isEmpty();

		// Now Alice MUST do MFA again
		mockMvc.perform(post("/realms/acme-td/login")
						.with(csrf())
						.cookie(trustedCookie)
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(redirectedUrl("/realms/acme-td/login/mfa"));

		// Password change revokes all trusted devices (rewind last_used_time_step so test runs in <1s without sleeping 30s)
		jdbcClient.sql("UPDATE user_totp_credentials SET last_used_time_step = NULL WHERE realm_id = :r AND user_id = :u")
				.param("r", acmeRealm.id())
				.param("u", alice.id())
				.update();
		String code2 = totpService.generateCurrentCode(aliceSecret, Instant.now().plusSeconds(30));
		MvcResult login2 = mockMvc.perform(post("/realms/acme-td/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andReturn();
		MvcResult verify2 = mockMvc.perform(post("/realms/acme-td/login/mfa")
						.cookie(sessionCookie(login2))
						.with(csrf())
						.param("factor", "totp")
						.param("code", code2)
						.param("trustDevice", "true"))
				.andExpect(redirectedUrl("/realms/acme-td/account"))
				.andReturn();
		String rawToken2 = extractCookieValue(findSetCookie(verify2, "warden_td_acme-td"), "warden_td_acme-td");
		Cookie authedAliceSession = sessionCookie(verify2);

		mockMvc.perform(post("/realms/acme-td/account/password")
						.cookie(authedAliceSession)
						.with(csrf())
						.param("currentPassword", USER_PASSWORD)
						.param("newPassword", NEW_PASSWORD)
						.param("confirmPassword", NEW_PASSWORD))
				.andExpect(status().is3xxRedirection());

		assertThat(trustedDeviceService.listActiveDevices(acmeRealm.id(), alice.id())).isEmpty();
		mockMvc.perform(post("/realms/acme-td/login")
						.with(csrf())
						.cookie(new Cookie("warden_td_acme-td", rawToken2))
						.param("username", "alice")
						.param("password", NEW_PASSWORD))
				.andExpect(redirectedUrl("/realms/acme-td/login/mfa"));
	}

	@Test
	void webauthnSecondFactorCompletesMfaAndRejectsWrongUser() throws Exception {
		User charlie = userService.create(acmeRealm.id(), "charlie", "charlie@acme.test", "Charlie", "Key");
		credentialService.setPassword(acmeRealm.id(), charlie.id(), USER_PASSWORD);

		TestSoftwareAuthenticator charlieAuth = new TestSoftwareAuthenticator();
		PasskeyRegistrationStart regStart = passkeyService.beginRegistration(acmeRealm, charlie);
		String regResponse = charlieAuth.createRegistrationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, regStart.challengeBase64Url(), false);
		UserPasskey enrolled = passkeyService.completeRegistration(
				acmeRealm, charlie, regStart.pendingChallenge(), regResponse, "YubiKey 5");

		// Password login triggers MFA redirect because WebAuthn 2FA is enabled on acme-td
		MvcResult loginResult = mockMvc.perform(post("/realms/acme-td/login")
						.with(csrf())
						.param("username", "charlie")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme-td/login/mfa"))
				.andReturn();
		Cookie mfaSession = sessionCookie(loginResult);

		// MFA page shows WebAuthn verification button
		mockMvc.perform(get("/realms/acme-td/login/mfa").cookie(mfaSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data-mfa-webauthn")))
				.andExpect(content().string(containsString("Verify with security key")));

		// Request WebAuthn 2FA options
		MvcResult optionsResult = mockMvc.perform(post("/realms/acme-td/login/mfa/webauthn/options")
						.cookie(mfaSession)
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.challenge").isString())
				.andExpect(jsonPath("$.allowCredentials[0].id").value(charlieAuth.credentialIdBase64Url()))
				.andReturn();
		JsonNode optsJson = jsonMapper.readTree(optionsResult.getResponse().getContentAsString());
		String challenge = optsJson.get("challenge").asString();

		// Wrong user's authenticator fails verification (401) and consumes challenge
		TestSoftwareAuthenticator attackerAuth = new TestSoftwareAuthenticator();
		String badAssertion = attackerAuth.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, challenge, null, false, 1L);
		mockMvc.perform(post("/realms/acme-td/login/mfa/webauthn/verify")
						.cookie(mfaSession)
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"credential\":" + badAssertion + "}"))
				.andExpect(status().isUnauthorized())
				.andExpect(unauthenticated());

		// Request fresh challenge and complete with Charlie's real security key + trustDevice=true
		MvcResult options2 = mockMvc.perform(post("/realms/acme-td/login/mfa/webauthn/options")
						.cookie(mfaSession)
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON))
				.andExpect(status().isOk())
				.andReturn();
		String challenge2 = jsonMapper.readTree(options2.getResponse().getContentAsString()).get("challenge").asString();
		String goodAssertion = charlieAuth.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, challenge2, null, false, 5L);

		MvcResult verifyResult = mockMvc.perform(post("/realms/acme-td/login/mfa/webauthn/verify")
						.cookie(mfaSession)
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"credential\":" + goodAssertion + ",\"trustDevice\":true}"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("AUTHENTICATED"))
				.andExpect(jsonPath("$.redirectUrl").value("/realms/acme-td/account"))
				.andExpect(authenticated().withUsername("charlie"))
				.andReturn();
		assertThat(findSetCookie(verifyResult, "warden_td_acme-td")).isNotNull();

		// Sign count was atomically updated
		UserPasskey updated = passkeyService.listPasskeys(acmeRealm.id(), charlie.id()).stream()
				.filter(pk -> pk.id().equals(enrolled.id()))
				.findFirst()
				.orElseThrow();
		assertThat(updated.signCount()).isEqualTo(5L);
		assertThat(trustedDeviceService.listActiveDevices(acmeRealm.id(), charlie.id())).hasSize(1);
	}

	@Test
	void conditionalMfaAdminsOnlyEnforcesOnAdminsOnly() throws Exception {
		Realm condRealm = realmService.create("cond-mfa", "Conditional MFA");
		condRealm = realmService.updateMfaSettings(condRealm.id(), true, true, false, false, 30, MfaPolicy.ADMINS_ONLY);

		Role adminRole = roleService.getOrCreate(condRealm.id(), Role.ADMIN_ROLE_NAME, "Realm Admin");
		User realmAdmin = userService.create(condRealm.id(), "radmin", "radmin@cond.test", "Realm", "Admin");
		credentialService.setPassword(condRealm.id(), realmAdmin.id(), USER_PASSWORD);
		roleService.assignRoleToUser(condRealm.id(), realmAdmin.id(), adminRole.id());

		User regularUser = userService.create(condRealm.id(), "member", "member@cond.test", "Regular", "User");
		credentialService.setPassword(condRealm.id(), regularUser.id(), USER_PASSWORD);

		// Non-admin logs straight into account without mandatory MFA enrollment
		mockMvc.perform(post("/realms/cond-mfa/login")
						.with(csrf())
						.param("username", "member")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/cond-mfa/account"))
				.andExpect(authenticated().withUsername("member"));

		// Admin without MFA is redirected to mandatory enrollment
		mockMvc.perform(post("/realms/cond-mfa/login")
						.with(csrf())
						.param("username", "radmin")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/cond-mfa/account/security?mfaRequired"));
	}

	@Test
	void adminMfaSettingsValidationEnforcesDependencies() throws Exception {
		Cookie adminSession = loginMasterAdmin();

		// Cannot enable Recovery Codes without TOTP
		mockMvc.perform(post("/admin/realms/acme-td/mfa/policy")
						.cookie(adminSession)
						.with(csrf())
						.param("mfaSettingsPresent", "true")
						.param("mfaPolicy", "NEVER")
						.param("recoveryCodesEnabled", "true")
						.param("trustedDeviceTtlDays", "30"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Recovery Codes cannot be enabled unless Authenticator App (TOTP) is enabled")));

		// Cannot require MFA with zero enabled strategies
		mockMvc.perform(post("/admin/realms/acme-td/mfa/policy")
						.cookie(adminSession)
						.with(csrf())
						.param("mfaSettingsPresent", "true")
						.param("mfaPolicy", "ALWAYS")
						.param("trustedDeviceTtlDays", "30"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Enable at least one MFA strategy")));

		// Cannot enable WebAuthn 2FA when passkeys disabled
		realmService.updateSecurityPolicy(
				globexRealm.id(), 8, false, false, false, false, true, 5, 900, false, false);
		mockMvc.perform(post("/admin/realms/globex-td/mfa/policy")
						.cookie(adminSession)
						.with(csrf())
						.param("mfaSettingsPresent", "true")
						.param("mfaPolicy", "NEVER")
						.param("totpMfaEnabled", "true")
						.param("webauthnMfaEnabled", "true")
						.param("trustedDeviceTtlDays", "30"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("WebAuthn 2FA requires Passkeys")));

		// Service layer enforces same constraints
		assertThatThrownBy(() -> realmService.updateMfaSettings(
				acmeRealm.id(), false, true, false, false, 30, MfaPolicy.NEVER))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> realmService.updateMfaSettings(
				acmeRealm.id(), false, false, false, false, 30, MfaPolicy.ADMINS_ONLY))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> realmService.updateMfaSettings(
				acmeRealm.id(), true, true, false, true, 999, MfaPolicy.NEVER))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void dataRetentionPurgesExpiredAndRevokedTrustedDevicesOnly() {
		Instant now = Instant.now();
		UUID activeId = insertTrustedDevice(acmeRealm.id(), alice.id(), now.plus(Duration.ofDays(5)), null);
		UUID expiredId = insertTrustedDevice(acmeRealm.id(), alice.id(), now.minus(Duration.ofMinutes(10)), null);
		UUID revokedId = insertTrustedDevice(acmeRealm.id(), alice.id(), now.plus(Duration.ofDays(5)), now.minus(Duration.ofMinutes(5)));

		DataRetentionResult result = dataRetentionService.runCleanup();
		assertThat(result.lockAcquired()).isTrue();
		assertThat(result.trustedDevicesDeleted()).isGreaterThanOrEqualTo(2);

		List<UUID> remaining = jdbcClient.sql("SELECT id FROM user_trusted_devices")
				.query(UUID.class)
				.list();
		assertThat(remaining).containsExactly(activeId);
		assertThat(remaining).doesNotContain(expiredId, revokedId);
	}

	@Test
	void realmExportImportAndApiRoundTripNewSlice4Settings() throws Exception {
		Realm source = realmService.create("slice4-src", "Slice 4 Source");
		source = realmService.updateMfaSettings(source.id(), true, false, true, true, 45, MfaPolicy.ADMINS_ONLY);
		source = realmService.updatePasswordHistoryCount(source.id(), 5);

		RealmConfigDocument exported = realmExportService.exportDocument(source.id());
		assertThat(exported.realm().securityPolicy().totpMfaEnabled()).isTrue();
		assertThat(exported.realm().securityPolicy().recoveryCodesEnabled()).isFalse();
		assertThat(exported.realm().securityPolicy().webauthnMfaEnabled()).isTrue();
		assertThat(exported.realm().securityPolicy().trustedDeviceEnabled()).isTrue();
		assertThat(exported.realm().securityPolicy().trustedDeviceTtlDays()).isEqualTo(45);
		assertThat(exported.realm().securityPolicy().mfaPolicy()).isEqualTo("ADMINS_ONLY");
		assertThat(exported.realm().securityPolicy().passwordHistoryCount()).isEqualTo(5);

		String json = realmExportService.export(source.id(), RealmExportFormat.JSON);
		realmService.delete(source.id());
		realmImportService.importConfig(json, RealmExportFormat.JSON, RealmImportStrategy.CREATE_ONLY);

		Realm reimported = realmService.getByName("slice4-src");
		assertThat(reimported.totpMfaEnabled()).isTrue();
		assertThat(reimported.recoveryCodesEnabled()).isFalse();
		assertThat(reimported.webauthnMfaEnabled()).isTrue();
		assertThat(reimported.trustedDeviceEnabled()).isTrue();
		assertThat(reimported.trustedDeviceTtlDays()).isEqualTo(45);
		assertThat(reimported.mfaPolicy()).isEqualTo(MfaPolicy.ADMINS_ONLY);
		assertThat(reimported.passwordHistoryCount()).isEqualTo(5);

		// REST API round-trip via M2M client_credentials bearer token
		OAuth2ClientWithSecret apiClient = oauth2ClientService.create(
				masterRealm.id(),
				"slice4-api-client",
				new OAuth2ClientSettings(
						"Slice 4 API Client",
						List.of("client_secret_basic"),
						List.of("client_credentials"),
						List.of(),
						List.of(),
						List.of(AdminApiScopes.READ, AdminApiScopes.WRITE),
						false,
						false,
						300,
						3600
				)
		);
		MvcResult tokenResult = mockMvc.perform(post("/realms/master/oauth2/token")
						.header(HttpHeaders.AUTHORIZATION, basicAuth("slice4-api-client", apiClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ + " " + AdminApiScopes.WRITE))
				.andExpect(status().isOk())
				.andReturn();
		String accessToken = jsonMapper.readTree(tokenResult.getResponse().getContentAsString())
				.get("access_token").asString();

		mockMvc.perform(patch("/api/v1/realms/slice4-src")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "securityPolicy": {
								    "mfaPolicy": "NEVER",
								    "trustedDeviceEnabled": true,
								    "trustedDeviceTtlDays": 21,
								    "passwordHistoryCount": 3
								  }
								}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.securityPolicy.mfaPolicy").value("NEVER"))
				.andExpect(jsonPath("$.securityPolicy.trustedDeviceEnabled").value(true))
				.andExpect(jsonPath("$.securityPolicy.trustedDeviceTtlDays").value(21))
				.andExpect(jsonPath("$.securityPolicy.passwordHistoryCount").value(3));
	}

	private static String basicAuth(String clientId, String secret) {
		String raw = clientId + ":" + secret;
		return "Basic " + java.util.Base64.getEncoder()
				.encodeToString(raw.getBytes(java.nio.charset.StandardCharsets.UTF_8));
	}

	private String enrollTotp(Realm realm, User user) {
		TotpSetupData setup = totpMfaService.beginEnrollment(realm, user);
		String code = totpService.generateCurrentCode(setup.base32Secret(), Instant.now());
		totpMfaService.confirmEnrollment(realm.id(), user.id(), code);
		return setup.base32Secret();
	}

	private Cookie loginMasterAdmin() throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", "admin")
						.param("password", ADMIN_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated().withUsername("admin"))
				.andReturn();
		return sessionCookie(result);
	}

	private static Cookie sessionCookie(MvcResult result) {
		Cookie cookie = result.getResponse().getCookie("SESSION");
		assertThat(cookie).isNotNull();
		return cookie;
	}

	private static String findSetCookie(MvcResult result, String cookieName) {
		String prefix = cookieName + "=";
		return result.getResponse().getHeaders(HttpHeaders.SET_COOKIE).stream()
				.filter(header -> header.startsWith(prefix))
				.findFirst()
				.orElse(null);
	}

	private UUID insertTrustedDevice(UUID realmId, UUID userId, Instant expiresAt, Instant revokedAt) {
		Instant created = Instant.now().minus(Duration.ofDays(1));
		String hash = TrustedDeviceService.hashToken(UUID.randomUUID().toString());
		return jdbcClient.sql("""
				INSERT INTO user_trusted_devices (
				    realm_id, user_id, token_hash, device_label, user_agent, ip_address,
				    created_at, last_used_at, expires_at, revoked_at
				)
				VALUES (:realmId, :userId, :hash, 'Chrome on Linux', 'UA', '127.0.0.1',
				        :created, :created, :expiresAt, :revokedAt)
				RETURNING id
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("hash", hash)
				.param("created", Timestamp.from(created))
				.param("expiresAt", Timestamp.from(expiresAt))
				.param("revokedAt", revokedAt != null ? Timestamp.from(revokedAt) : null)
				.query(UUID.class)
				.single();
	}

	private static String extractCookieValue(String setCookieHeader, String cookieName) {
		if (setCookieHeader == null) {
			return null;
		}
		String prefix = cookieName + "=";
		int start = setCookieHeader.indexOf(prefix);
		if (start < 0) {
			return null;
		}
		int valueStart = start + prefix.length();
		int end = setCookieHeader.indexOf(';', valueStart);
		return end >= 0 ? setCookieHeader.substring(valueStart, end) : setCookieHeader.substring(valueStart);
	}

}
