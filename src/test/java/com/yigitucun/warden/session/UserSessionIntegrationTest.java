package com.yigitucun.warden.session;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.session.application.UserSessionNotFoundException;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.session.domain.UserSession;
import com.yigitucun.warden.session.infrastructure.UserSessionQueryRepository;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.userlifecycle.application.UserLifecycleService;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class UserSessionIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "Admin-Correct-Password-123!";
	private static final String USER_PASSWORD = "correct-horse-battery-staple";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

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
	private UserSessionService userSessionService;

	@Autowired
	private TrustedDeviceService trustedDeviceService;

	@Autowired
	private UserLifecycleService userLifecycleService;

	@Autowired
	private UserSessionQueryRepository userSessionQueryRepository;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User aliceAcme;
	private User aliceGlobex;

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

		aliceAcme = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Acme");
		credentialService.setPassword(acmeRealm.id(), aliceAcme.id(), USER_PASSWORD);

		aliceGlobex = userService.create(globexRealm.id(), "alice", "alice@globex.test", "Alice", "Globex");
		credentialService.setPassword(globexRealm.id(), aliceGlobex.id(), USER_PASSWORD);

		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		jdbcClient.sql("DELETE FROM user_trusted_devices").update();
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM SPRING_SESSION").update();
		jdbcClient.sql("DELETE FROM jwk_keys").update();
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
		clientService.findAllByRealm(masterRealm.id()).forEach(client -> clientService.delete(masterRealm.id(), client.id()));
		userService.findAllByRealm(masterRealm.id()).forEach(user -> {
			credentialService.deleteAllForUser(masterRealm.id(), user.id());
			userService.delete(masterRealm.id(), user.id());
		});
	}

	@Test
	void loginRecordsActiveSessionAndLogoutRevokesIt() throws Exception {
		Cookie sessionCookie = login("acme", "alice", USER_PASSWORD, "WardenTestBrowser/1.0");

		List<UserSession> activeSessions = userSessionService.findActiveByUser(acmeRealm.id(), aliceAcme.id());
		assertThat(activeSessions).hasSize(1);
		assertThat(activeSessions.getFirst().userAgent()).isEqualTo("WardenTestBrowser/1.0");
		assertThat(activeSessions.getFirst().ipAddress()).isNotBlank();
		assertThat(activeSessions.getFirst().isRevoked()).isFalse();

		mockMvc.perform(post("/realms/acme/logout")
						.cookie(sessionCookie)
						.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());

		assertThat(userSessionService.findActiveByUser(acmeRealm.id(), aliceAcme.id())).isEmpty();
	}

	@Test
	void revokingSingleSessionImmediatelyInvalidatesHttpSessionAndRecordsAuditLog() throws Exception {
		Cookie aliceCookie = login("acme", "alice", USER_PASSWORD, "AliceLaptop/2.0");

		mockMvc.perform(get("/").cookie(aliceCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/account"));

		List<UserSession> activeSessions = userSessionService.findActiveByUser(acmeRealm.id(), aliceAcme.id());
		assertThat(activeSessions).hasSize(1);
		UUID sessionRecordId = activeSessions.getFirst().id();

		Cookie adminCookie = login("master", "admin", ADMIN_PASSWORD, "AdminBrowser/1.0");

		// Admin Sessions page lists alice's active session
		mockMvc.perform(get("/admin/realms/acme/sessions").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Active Sessions")))
				.andExpect(content().string(containsString("alice")))
				.andExpect(content().string(containsString("AliceLaptop/2.0")));

		// Admin revokes single session via htmx DELETE
		mockMvc.perform(delete("/admin/realms/acme/sessions/" + sessionRecordId)
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Session revoked.")))
				.andExpect(content().string(containsString("No active sessions")));

		assertThat(userSessionService.findActiveByUser(acmeRealm.id(), aliceAcme.id())).isEmpty();

		List<AuditLog> revokeLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.SESSION_REVOKED.name(), 0, 10)
				.items();
		assertThat(revokeLogs).hasSize(1);
		assertThat(revokeLogs.getFirst().targetId()).isEqualTo(sessionRecordId.toString());

		// Alice's next HTTP request is immediately dropped to login
		mockMvc.perform(get("/").cookie(aliceCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());
	}

	@Test
	void revokeAllUserSessionsInvalidatesAllHttpSessionsAndOAuth2AuthorizationsWithinRealm() throws Exception {
		Cookie aliceSession1 = login("acme", "alice", USER_PASSWORD, "Device-One/1.0");
		Cookie aliceSession2 = login("acme", "alice", USER_PASSWORD, "Device-Two/2.0");
		Cookie globexAliceSession = login("globex", "alice", USER_PASSWORD, "GlobexDevice/1.0");

		assertThat(userSessionService.findActiveByUser(acmeRealm.id(), aliceAcme.id())).hasSize(2);

		// Create OAuth2 clients and authorization rows in both realms
		OAuth2Client acmeClient = createClient(acmeRealm.id(), "acme-app");
		OAuth2Client globexClient = createClient(globexRealm.id(), "globex-app");
		insertOAuth2Authorization("auth-acme-1", acmeRealm.id(), acmeClient.id(), "alice");
		insertOAuth2Authorization("auth-globex-1", globexRealm.id(), globexClient.id(), "alice");

		Cookie adminCookie = login("master", "admin", ADMIN_PASSWORD, "AdminBrowser/1.0");

		// User detail Sessions tab renders Active sessions card
		mockMvc.perform(get("/admin/realms/acme/users/" + aliceAcme.id() + "?tab=sessions").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Active sessions")))
				.andExpect(content().string(containsString("Sign out all sessions")))
				.andExpect(content().string(containsString("Device-One/1.0")))
				.andExpect(content().string(containsString("Device-Two/2.0")));

		// Admin revokes all sessions for alice in acme
		mockMvc.perform(post("/admin/realms/acme/users/" + aliceAcme.id() + "/sessions/revoke-all")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("All sessions and OAuth2 tokens revoked.")))
				.andExpect(content().string(containsString("No active sessions for this user.")));

		// Both HTTP sessions in acme are dropped
		mockMvc.perform(get("/").cookie(aliceSession1))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());
		mockMvc.perform(get("/").cookie(aliceSession2))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());

		// OAuth2 authorization in acme is removed, while globex authorization and session remain intact
		Long acmeAuthCount = jdbcClient.sql("SELECT COUNT(*) FROM oauth2_authorizations WHERE realm_id = :realmId")
				.param("realmId", acmeRealm.id())
				.query(Long.class)
				.single();
		Long globexAuthCount = jdbcClient.sql("SELECT COUNT(*) FROM oauth2_authorizations WHERE realm_id = :realmId")
				.param("realmId", globexRealm.id())
				.query(Long.class)
				.single();
		assertThat(acmeAuthCount).isZero();
		assertThat(globexAuthCount).isEqualTo(1L);

		mockMvc.perform(get("/").cookie(globexAliceSession))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/globex/account"));

		List<AuditLog> revokeAllLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.USER_SESSIONS_REVOKED.name(), 0, 10)
				.items();
		assertThat(revokeAllLogs).hasSize(1);
		assertThat(revokeAllLogs.getFirst().targetId()).isEqualTo(aliceAcme.id().toString());
	}

	@Test
	void crossRealmSessionRevocationIsRejected() throws Exception {
		Cookie acmeAliceCookie = login("acme", "alice", USER_PASSWORD, "AcmeDevice/1.0");
		UUID acmeSessionId = userSessionService.findActiveByUser(acmeRealm.id(), aliceAcme.id()).getFirst().id();

		// Direct service cross-realm call fails
		assertThatThrownBy(() -> userSessionService.revokeSession(globexRealm.id(), acmeSessionId))
				.isInstanceOf(UserSessionNotFoundException.class);

		Cookie adminCookie = login("master", "admin", ADMIN_PASSWORD, "AdminBrowser/1.0");

		// Admin endpoint cross-realm attempt returns 404
		mockMvc.perform(post("/admin/realms/globex/sessions/" + acmeSessionId + "/revoke")
						.cookie(adminCookie)
						.with(csrf()))
				.andExpect(status().isNotFound());

		// Acme session remains active and usable
		assertThat(userSessionService.findActiveByUser(acmeRealm.id(), aliceAcme.id())).hasSize(1);
		mockMvc.perform(get("/").cookie(acmeAliceCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/account"));

		// Cross-realm touchIfStale must NOT update another realm's session row
		UserSession acmeSession = userSessionService.findActiveByUser(acmeRealm.id(), aliceAcme.id()).getFirst();
		Instant futureNow = acmeSession.lastAccessedAt().plusSeconds(300);
		int crossRealmTouched = userSessionQueryRepository.touchIfStale(
				globexRealm.id(), acmeSession.sessionId(), futureNow, futureNow.minusSeconds(60));
		assertThat(crossRealmTouched).isZero();
		int ownRealmTouched = userSessionQueryRepository.touchIfStale(
				acmeRealm.id(), acmeSession.sessionId(), futureNow, futureNow.minusSeconds(60));
		assertThat(ownRealmTouched).isEqualTo(1);
	}

	@Test
	void deletingUserViaAdminUiAndAdminApiImmediatelyInvalidatesHttpSessionOAuth2TokensAndTrustedDevices() throws Exception {
		// 1. Delete a master Super Admin via Admin UI -> immediately invalidates their active HTTP session & OAuth2 tokens
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User secondSuperAdmin = userService.create(
				masterRealm.id(), "super-two", "super-two@master.test", "Super", "Two");
		credentialService.setPassword(masterRealm.id(), secondSuperAdmin.id(), ADMIN_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), secondSuperAdmin.id(), adminRole.id());

		Realm masterWithTd = realmService.updateMfaSettings(
				masterRealm.id(), true, true, false, true, 30, masterRealm.mfaPolicy());
		OAuth2Client masterApp = createClient(masterRealm.id(), "master-del-app");
		insertOAuth2Authorization("auth-master-del", masterRealm.id(), masterApp.id(), "super-two");
		issueTrustedDevice(masterWithTd, secondSuperAdmin);

		Cookie superTwoCookie = login("master", "super-two", ADMIN_PASSWORD, "SuperTwoBrowser/1.0");
		mockMvc.perform(get("/admin/realms/acme").cookie(superTwoCookie))
				.andExpect(status().isOk());

		Cookie primaryAdminCookie = login("master", "admin", ADMIN_PASSWORD, "PrimaryAdmin/1.0");
		mockMvc.perform(delete("/admin/realms/master/users/" + secondSuperAdmin.id())
						.cookie(primaryAdminCookie)
						.with(csrf()))
				.andExpect(status().is3xxRedirection());

		// Deleted Super Admin's active HTTP session is immediately dropped
		mockMvc.perform(get("/admin/realms/acme").cookie(superTwoCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());
		assertThat(countOAuth2Authorizations(masterRealm.id(), "super-two")).isZero();
		assertThat(trustedDeviceService.listActiveDevices(masterRealm.id(), secondSuperAdmin.id())).isEmpty();
		assertThat(userService.findById(masterRealm.id(), secondSuperAdmin.id())).isEmpty();

		// 2. Delete an acme user via Admin REST API -> immediately invalidates active HTTP session, OAuth2 tokens & trusted devices
		Realm acmeWithTd = realmService.updateMfaSettings(
				acmeRealm.id(), true, true, false, true, 30, acmeRealm.mfaPolicy());
		OAuth2Client acmeApp = createClient(acmeRealm.id(), "acme-del-app");
		insertOAuth2Authorization("auth-acme-del", acmeRealm.id(), acmeApp.id(), "alice");
		issueTrustedDevice(acmeWithTd, aliceAcme);
		Cookie aliceCookie = login("acme", "alice", USER_PASSWORD, "AliceBrowser/1.0");
		mockMvc.perform(get("/realms/acme/account").cookie(aliceCookie))
				.andExpect(status().isOk());

		String masterApiToken = obtainMasterApiToken();
		mockMvc.perform(delete("/api/v1/realms/acme/users/" + aliceAcme.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterApiToken))
				.andExpect(status().isNoContent());

		mockMvc.perform(get("/realms/acme/account").cookie(aliceCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());
		assertThat(countOAuth2Authorizations(acmeRealm.id(), "alice")).isZero();
		assertThat(trustedDeviceService.listActiveDevices(acmeRealm.id(), aliceAcme.id())).isEmpty();
		assertThat(userService.findById(acmeRealm.id(), aliceAcme.id())).isEmpty();
	}

	@Test
	void failClosedSessionRevocationRejectsSessionWhenTrackingRowMissingOrUserDisabled() throws Exception {
		// 1. Delete user_sessions row directly while leaving SPRING_SESSION intact -> MUST fail closed
		Cookie aliceCookie = login("acme", "alice", USER_PASSWORD, "FailClosedBrowser/1.0");
		mockMvc.perform(get("/realms/acme/account").cookie(aliceCookie))
				.andExpect(status().isOk());

		jdbcClient.sql("DELETE FROM user_sessions WHERE realm_id = :realmId AND user_id = :userId")
				.param("realmId", acmeRealm.id())
				.param("userId", aliceAcme.id())
				.update();

		mockMvc.perform(get("/realms/acme/account").cookie(aliceCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());

		// 2. Disable user directly in DB while leaving both user_sessions and SPRING_SESSION intact -> MUST fail closed
		Cookie aliceCookie2 = login("acme", "alice", USER_PASSWORD, "FailClosedBrowser/2.0");
		mockMvc.perform(get("/realms/acme/account").cookie(aliceCookie2))
				.andExpect(status().isOk());

		jdbcClient.sql("UPDATE users SET enabled = FALSE WHERE realm_id = :realmId AND id = :userId")
				.param("realmId", acmeRealm.id())
				.param("userId", aliceAcme.id())
				.update();

		mockMvc.perform(get("/realms/acme/account").cookie(aliceCookie2))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());
	}

	@Test
	void adminPasswordResetAndDisableViaUiAndApiRevokeActiveSessionsOAuth2TokensAndTrustedDevices() throws Exception {
		Realm acmeWithTd = realmService.updateMfaSettings(
				acmeRealm.id(), true, true, false, true, 30, acmeRealm.mfaPolicy());
		OAuth2Client acmeApp = createClient(acmeRealm.id(), "acme-pw-app");
		Cookie adminCookie = login("master", "admin", ADMIN_PASSWORD, "AdminBrowser/1.0");
		String masterApiToken = obtainMasterApiToken();

		// 1. Admin UI password reset revokes active HTTP session, OAuth2 authorizations, and trusted devices
		Cookie aliceSession1 = login("acme", "alice", USER_PASSWORD, "AlicePwResetUI/1.0");
		insertOAuth2Authorization("auth-pw-ui", acmeRealm.id(), acmeApp.id(), "alice");
		issueTrustedDevice(acmeWithTd, aliceAcme);

		mockMvc.perform(post("/admin/realms/acme/users/" + aliceAcme.id() + "/password")
						.cookie(adminCookie)
						.with(csrf())
						.param("password", "AdminResetPass-1!")
						.param("confirmPassword", "AdminResetPass-1!"))
				.andExpect(status().is3xxRedirection());

		mockMvc.perform(get("/realms/acme/account").cookie(aliceSession1))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());
		assertThat(countOAuth2Authorizations(acmeRealm.id(), "alice")).isZero();
		assertThat(trustedDeviceService.listActiveDevices(acmeRealm.id(), aliceAcme.id())).isEmpty();

		// 2. Admin API password reset revokes active HTTP session, OAuth2 authorizations, and trusted devices
		Cookie aliceSession2 = login("acme", "alice", "AdminResetPass-1!", "AlicePwResetAPI/1.0");
		insertOAuth2Authorization("auth-pw-api", acmeRealm.id(), acmeApp.id(), "alice");
		issueTrustedDevice(acmeWithTd, aliceAcme);

		mockMvc.perform(put("/api/v1/realms/acme/users/" + aliceAcme.id() + "/password")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterApiToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"password\":\"AdminResetPass-2!\"}"))
				.andExpect(status().isNoContent());

		mockMvc.perform(get("/realms/acme/account").cookie(aliceSession2))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());
		assertThat(countOAuth2Authorizations(acmeRealm.id(), "alice")).isZero();
		assertThat(trustedDeviceService.listActiveDevices(acmeRealm.id(), aliceAcme.id())).isEmpty();

		// 3. Admin UI disable revokes trusted devices AND active sessions
		Cookie aliceSession3 = login("acme", "alice", "AdminResetPass-2!", "AliceDisableUI/1.0");
		issueTrustedDevice(acmeWithTd, aliceAcme);

		mockMvc.perform(post("/admin/realms/acme/users/" + aliceAcme.id() + "/status")
						.cookie(adminCookie)
						.with(csrf())
						.param("enabled", "false"))
				.andExpect(status().is3xxRedirection());

		mockMvc.perform(get("/realms/acme/account").cookie(aliceSession3))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());
		assertThat(trustedDeviceService.listActiveDevices(acmeRealm.id(), aliceAcme.id())).isEmpty();

		// Re-enable and verify Admin API PATCH enabled=false also revokes trusted devices AND active sessions
		userService.setEnabled(acmeRealm.id(), aliceAcme.id(), true);
		Cookie aliceSession4 = login("acme", "alice", "AdminResetPass-2!", "AliceDisableAPI/1.0");
		issueTrustedDevice(acmeWithTd, aliceAcme);

		mockMvc.perform(patch("/api/v1/realms/acme/users/" + aliceAcme.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterApiToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"enabled\":false}"))
				.andExpect(status().isOk());

		mockMvc.perform(get("/realms/acme/account").cookie(aliceSession4))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());
		assertThat(trustedDeviceService.listActiveDevices(acmeRealm.id(), aliceAcme.id())).isEmpty();
	}

	@Test
	void adminUserSecurityRevokeSessionEnforcesOwnershipBeforeRevoking() throws Exception {
		User bobAcme = userService.create(acmeRealm.id(), "bob", "bob@acme.test", "Bob", "Acme");
		credentialService.setPassword(acmeRealm.id(), bobAcme.id(), USER_PASSWORD);

		Cookie bobCookie = login("acme", "bob", USER_PASSWORD, "BobLaptop/1.0");
		UUID bobSessionRecordId = userSessionService.findActiveByUser(acmeRealm.id(), bobAcme.id()).getFirst().id();
		Cookie adminCookie = login("master", "admin", ADMIN_PASSWORD, "AdminBrowser/1.0");

		// Attempt to revoke Bob's session via Alice's user endpoint -> 404 AND Bob's session MUST remain intact!
		mockMvc.perform(post("/admin/realms/acme/users/" + aliceAcme.id() + "/sessions/" + bobSessionRecordId + "/revoke")
						.cookie(adminCookie)
						.with(csrf()))
				.andExpect(status().isNotFound());

		assertThat(userSessionService.findActiveByUser(acmeRealm.id(), bobAcme.id())).hasSize(1);
		mockMvc.perform(get("/realms/acme/account").cookie(bobCookie))
				.andExpect(status().isOk());
	}

	@Test
	void userLifecycleCreateAtomicityRollsBackUserWhenTransactionPostActionFails() {
		assertThatThrownBy(() -> userLifecycleService.createUserWithOptionalPassword(
				acmeRealm.id(),
				"atomic-fail-user",
				"atomic-fail@acme.test",
				"Atomic",
				"Fail",
				"Strong-Initial-Pass-123!",
				saved -> {
					throw new IllegalStateException("Simulated post-create DB/audit failure");
				}
		)).isInstanceOf(IllegalStateException.class);

		assertThat(userService.findByUsername(acmeRealm.id(), "atomic-fail-user")).isEmpty();
	}

	private long countOAuth2Authorizations(UUID realmId, String principalName) {
		return jdbcClient.sql(
				"SELECT COUNT(*) FROM oauth2_authorizations WHERE realm_id = :realmId AND principal_name = :principal")
				.param("realmId", realmId)
				.param("principal", principalName)
				.query(Long.class)
				.single();
	}

	private void issueTrustedDevice(Realm realm, User user) {
		MockHttpServletRequest tdReq = new MockHttpServletRequest();
		tdReq.setRemoteAddr("127.0.0.1");
		tdReq.addHeader("User-Agent", "Mozilla/5.0 Chrome/130.0");
		trustedDeviceService.issueTrustedDevice(realm, user, tdReq, new MockHttpServletResponse());
	}

	private String obtainMasterApiToken() throws Exception {
		OAuth2ClientWithSecret apiClient = clientService.create(
				masterRealm.id(),
				"master-sess-api-" + UUID.randomUUID().toString().substring(0, 6),
				new OAuth2ClientSettings(
						"Master Session API",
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
		MvcResult tokenRes = mockMvc.perform(post("/realms/master/oauth2/token")
						.with(httpBasic(apiClient.client().clientId(), apiClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ + " " + AdminApiScopes.WRITE))
				.andExpect(status().isOk())
				.andReturn();
		return JSON_MAPPER.readTree(tokenRes.getResponse().getContentAsString()).get("access_token").asString();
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
