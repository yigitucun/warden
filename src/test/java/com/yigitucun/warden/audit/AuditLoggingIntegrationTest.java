package com.yigitucun.warden.audit;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogPage;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.jwk.domain.JwkKey;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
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
import org.springframework.jdbc.core.simple.JdbcClient;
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
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class AuditLoggingIntegrationTest extends AbstractIntegrationTest {

	private static final String VALID_PASSWORD = "correct-horse-battery-staple";
	private static final String WRONG_PASSWORD = "wrong-secret-password-attempt";
	private static final String RESET_PASSWORD = "brand-new-secret-password-999";
	private static final Pattern ONE_TIME_SECRET_PATTERN = Pattern.compile(
			"<code class=\"font-mono text-xs text-foreground break-all select-all\">([^<]+)</code>");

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

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private JwkKeyService jwkKeyService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;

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
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM audit_logs").update();
		jwkKeyRepository.deleteAll();
		roleRepository.deleteAll();
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				clientService.findAllByRealm(realm.id())
						.forEach(client -> clientService.delete(realm.id(), client.id()));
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
	void recordsLoginSuccessAndFailureWithoutLeakingPasswords() throws Exception {
		mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", WRONG_PASSWORD))
				.andExpect(status().is3xxRedirection());

		userService.setEnabled(acmeRealm.id(), alice.id(), false);
		mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", VALID_PASSWORD))
				.andExpect(status().is3xxRedirection());
		userService.setEnabled(acmeRealm.id(), alice.id(), true);

		login("acme", "alice");

		AuditLogPage acmeLogs = auditLogService.findPageByRealm(acmeRealm.id(), null, 0, 20);
		assertThat(acmeLogs.items())
				.extracting(AuditLog::action)
				.contains(AuditAction.LOGIN_SUCCESS.name(), AuditAction.LOGIN_FAILURE.name());

		List<AuditLog> failureLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.LOGIN_FAILURE.name(), 0, 20)
				.items();
		assertThat(failureLogs)
				.extracting(AuditLog::details)
				.contains("Invalid credentials", "Account disabled")
				.doesNotContain("DisabledException", "BadCredentialsException");

		assertThat(acmeLogs.items()).allSatisfy(log -> {
			assertThat(String.valueOf(log.details())).doesNotContain(VALID_PASSWORD).doesNotContain(WRONG_PASSWORD);
			assertThat(String.valueOf(log.targetId())).doesNotContain(VALID_PASSWORD).doesNotContain(WRONG_PASSWORD);
		});
	}

	@Test
	void recordsCriticalAdminActionsWithoutLeakingSecretsOrPrivateKeysAndSupportsUiFilteringAndIsolation() throws Exception {
		Cookie adminCookie = login("master", "admin");

		// 1. User password reset
		mockMvc.perform(post("/admin/realms/acme/users/" + alice.id() + "/password")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("password", RESET_PASSWORD)
						.param("confirmPassword", RESET_PASSWORD))
				.andExpect(status().isOk());

		// 2. Role create + assign + revoke
		mockMvc.perform(post("/admin/realms/acme/roles")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("name", "auditor")
						.param("description", "Read-only auditor"))
				.andExpect(status().isOk());
		Role auditor = roleService.findByName(acmeRealm.id(), "auditor").orElseThrow();

		mockMvc.perform(post("/admin/realms/acme/users/" + alice.id() + "/roles")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("roleId", auditor.id().toString()))
				.andExpect(status().isOk());

		mockMvc.perform(delete("/admin/realms/acme/users/" + alice.id() + "/roles/" + auditor.id())
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk());

		// 3. Confidential client create + secret rotate
		mockMvc.perform(post("/admin/realms/acme/clients")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("clientId", "acme-audited-client")
						.param("clientName", "Audited Client")
						.param("clientType", "confidential")
						.param("authenticationMethods", "client_secret_basic")
						.param("grantTypes", "client_credentials")
						.param("accessTokenTtlSeconds", "900")
						.param("refreshTokenTtlSeconds", "86400"))
				.andExpect(status().isOk());
		OAuth2Client client = clientService.findByClientId(acmeRealm.id(), "acme-audited-client").orElseThrow();

		MvcResult rotateSecretResult = mockMvc.perform(
						post("/admin/realms/acme/clients/" + client.id() + "/secret/rotate")
								.cookie(adminCookie)
								.with(csrf())
								.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andReturn();
		Matcher matcher = ONE_TIME_SECRET_PATTERN.matcher(rotateSecretResult.getResponse().getContentAsString());
		assertThat(matcher.find()).isTrue();
		String rotatedSecret = matcher.group(1);

		// 4. JWK rotate + revoke
		mockMvc.perform(post("/admin/realms/acme/keys/rotate")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk());
		JwkKey generatedKey = jwkKeyService.findAllByRealm(acmeRealm.id()).getFirst();

		mockMvc.perform(post("/admin/realms/acme/keys/" + generatedKey.id() + "/revoke")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk());

		// 5. Record a globex event to verify cross-realm isolation
		auditLogService.record(globexRealm.id(), null, "globex-actor", AuditAction.USER_CREATED,
				"USER", "globex-secret-target", "10.0.0.99", "test-agent", "globex-only-detail");

		// Verify all actions recorded and zero sensitive data leaked
		List<AuditLog> acmeLogs = auditLogService.findPageByRealm(acmeRealm.id(), null, 0, 50).items();
		assertThat(acmeLogs).extracting(AuditLog::action).contains(
				AuditAction.USER_PASSWORD_RESET.name(),
				AuditAction.ROLE_CREATED.name(),
				AuditAction.USER_ROLE_ASSIGNED.name(),
				AuditAction.USER_ROLE_REVOKED.name(),
				AuditAction.CLIENT_CREATED.name(),
				AuditAction.CLIENT_SECRET_ROTATED.name(),
				AuditAction.JWK_ROTATED.name(),
				AuditAction.JWK_REVOKED.name()
		);

		assertThat(acmeLogs).allSatisfy(log -> {
			String serialized = String.valueOf(log.details()) + "|" + String.valueOf(log.targetId());
			assertThat(serialized)
					.doesNotContain(RESET_PASSWORD)
					.doesNotContain(rotatedSecret)
					.doesNotContain(generatedKey.encryptedPrivateJwk())
					.doesNotContain("v1:")
					.doesNotContain("v2:");
		});

		// Verify Audit Logs UI renders acme logs, hides globex logs, supports filtering and pagination
		mockMvc.perform(get("/admin/realms/acme/audit-logs").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<title>Audit Logs - Warden Admin</title>")))
				.andExpect(content().string(containsString("CLIENT_SECRET_ROTATED")))
				.andExpect(content().string(containsString("JWK_REVOKED")))
				.andExpect(content().string(containsString("tabular-nums")))
				.andExpect(content().string(not(containsString("globex-secret-target"))))
				.andExpect(content().string(not(containsString("globex-only-detail"))))
				.andExpect(content().string(not(containsString(rotatedSecret))))
				.andExpect(content().string(not(containsString(RESET_PASSWORD))));

		mockMvc.perform(get("/admin/realms/acme/audit-logs")
						.cookie(adminCookie)
						.queryParam("action", AuditAction.JWK_REVOKED.name()))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString(generatedKey.kid())))
				.andExpect(content().string(containsString("Page 1 of 1 (1 total)")));

		mockMvc.perform(get("/admin/realms/acme/audit-logs")
						.cookie(adminCookie)
						.queryParam("size", "2")
						.queryParam("page", "1"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Page 2 of")));

		mockMvc.perform(get("/admin/realms/does-not-exist/audit-logs").cookie(adminCookie))
				.andExpect(status().isNotFound());
	}

	private Cookie login(String realmName, String username) throws Exception {
		MvcResult loginResult = mockMvc.perform(post("/realms/" + realmName + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", VALID_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

}
