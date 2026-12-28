package com.yigitucun.warden.api;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.security.infrastructure.SecurityConfiguration;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.session.domain.UserSession;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
@TestPropertySource(properties = {
		"springdoc.api-docs.enabled=true",
		"springdoc.swagger-ui.enabled=true"
})
class AdminRestApiPart2IntegrationTest extends AbstractIntegrationTest {

	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
	};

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
	private GroupService groupService;

	@Autowired
	private UserSessionService userSessionService;

	@Autowired
	private IdentityProviderService identityProviderService;

	@Autowired
	private RealmSmtpService realmSmtpService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private OAuth2ClientWithSecret masterAdminClient;
	private OAuth2ClientWithSecret acmeAdminClient;

	@BeforeEach
	void setUp() {
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		this.globexRealm = this.realmService.create("globex", "Globex Inc");

		this.masterAdminClient = createServiceClient(
				this.masterRealm.id(),
				"master-p2-admin",
				List.of(AdminApiScopes.READ, AdminApiScopes.WRITE)
		);
		this.acmeAdminClient = createServiceClient(
				this.acmeRealm.id(),
				"acme-p2-admin",
				List.of(AdminApiScopes.READ, AdminApiScopes.WRITE)
		);
	}

	@AfterEach
	void tearDown() {
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM user_sessions WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM realm_identity_providers WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM realm_smtp_settings WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM oauth2_authorizations WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM groups WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM roles WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.userService.findAllByRealm(realm.id()).forEach(user -> {
					this.credentialService.deleteAllForUser(realm.id(), user.id());
					this.userService.delete(realm.id(), user.id());
				});
				this.realmService.delete(realm.id());
			}
		}
		this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id IS NULL OR realm_id = :realmId")
				.param("realmId", this.masterRealm.id()).update();
		this.jdbcClient.sql("DELETE FROM oauth2_authorizations WHERE realm_id = :realmId")
				.param("realmId", this.masterRealm.id()).update();
		this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :realmId")
				.param("realmId", this.masterRealm.id()).update();
		this.identityProviderService.clearCache();
	}

	@Test
	void usersCrudPasswordResetRoleGroupAssignmentsAndCrossRealm404() throws Exception {
		String acmeToken = obtainClientCredentialsToken(
				"acme",
				this.acmeAdminClient.client().clientId(),
				this.acmeAdminClient.rawClientSecret(),
				AdminApiScopes.READ + " " + AdminApiScopes.WRITE
		);
		String acmeReadOnlyToken = obtainClientCredentialsToken(
				"acme",
				this.acmeAdminClient.client().clientId(),
				this.acmeAdminClient.rawClientSecret(),
				AdminApiScopes.READ
		);

		this.roleService.create(this.acmeRealm.id(), "developer", "Developer role");
		var engGroup = this.groupService.create(this.acmeRealm.id(), "engineering", "Engineering group");
		var inheritedRole = this.roleService.create(this.acmeRealm.id(), "ci-runner", "CI role");
		this.groupService.addRole(this.acmeRealm.id(), engGroup.id(), inheritedRole.id());

		// Read-only token rejected on mutation
		this.mockMvc.perform(post("/api/v1/realms/acme/users")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeReadOnlyToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"username":"denied","email":"denied@acme.test"}
								"""))
				.andExpect(status().isForbidden())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		// Create user with password, enabled=true, emailVerified=true
		String initialPassword = "Initial-Password-123!";
		MvcResult createResult = this.mockMvc.perform(post("/api/v1/realms/acme/users")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "username": "alice",
								  "email": "alice@acme.test",
								  "firstName": "Alice",
								  "lastName": "Smith",
								  "password": "%s",
								  "enabled": true,
								  "emailVerified": true
								}
								""".formatted(initialPassword)))
				.andExpect(status().isCreated())
				.andExpect(header().string(HttpHeaders.LOCATION, containsString("/api/v1/realms/acme/users/")))
				.andExpect(jsonPath("$.username").value("alice"))
				.andExpect(jsonPath("$.email").value("alice@acme.test"))
				.andExpect(jsonPath("$.enabled").value(true))
				.andExpect(jsonPath("$.emailVerified").value(true))
				.andExpect(jsonPath("$.hasPassword").value(true))
				.andExpect(jsonPath("$.password").doesNotExist())
				.andExpect(jsonPath("$.secretHash").doesNotExist())
				.andReturn();

		String createBody = createResult.getResponse().getContentAsString();
		assertThat(createBody).doesNotContain(initialPassword).doesNotContain("$argon2");
		UUID aliceId = UUID.fromString((String) parseJson(createBody).get("id"));
		assertThat(this.credentialService.verifyPassword(this.acmeRealm.id(), aliceId, initialPassword)).isTrue();

		// List paginated with search and page size cap (>100 capped to 100)
		this.mockMvc.perform(get("/api/v1/realms/acme/users")
						.param("q", "ali")
						.param("page", "0")
						.param("size", "500")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.pageSize").value(100))
				.andExpect(jsonPath("$.totalItems").value(1))
				.andExpect(jsonPath("$.items[0].username").value("alice"));

		// PATCH profile, emailVerified, enabled
		this.mockMvc.perform(patch("/api/v1/realms/acme/users/" + aliceId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"firstName":"Alicia","enabled":false,"emailVerified":false}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.firstName").value("Alicia"))
				.andExpect(jsonPath("$.lastName").value("Smith"))
				.andExpect(jsonPath("$.enabled").value(false))
				.andExpect(jsonPath("$.emailVerified").value(false));

		// PUT password reset (never echoed or logged)
		String nextPassword = "Rotated-Password-456!";
		MvcResult pwResult = this.mockMvc.perform(put("/api/v1/realms/acme/users/" + aliceId + "/password")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"password":"%s"}
								""".formatted(nextPassword)))
				.andExpect(status().isNoContent())
				.andReturn();
		assertThat(pwResult.getResponse().getContentAsString()).isEmpty();
		assertThat(this.credentialService.verifyPassword(this.acmeRealm.id(), aliceId, nextPassword)).isTrue();
		assertThat(this.credentialService.verifyPassword(this.acmeRealm.id(), aliceId, initialPassword)).isFalse();

		// Assign role and group, verify effectiveRoles includes inherited role
		this.mockMvc.perform(put("/api/v1/realms/acme/users/" + aliceId + "/roles/developer")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.roles", hasItem("developer")));

		this.mockMvc.perform(put("/api/v1/realms/acme/users/" + aliceId + "/groups/engineering")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.groups", hasItem("engineering")))
				.andExpect(jsonPath("$.effectiveRoles", hasItem("developer")))
				.andExpect(jsonPath("$.effectiveRoles", hasItem("ci-runner")));

		// Revoke role and group
		this.mockMvc.perform(delete("/api/v1/realms/acme/users/" + aliceId + "/roles/developer")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isNoContent());

		this.mockMvc.perform(delete("/api/v1/realms/acme/users/" + aliceId + "/groups/engineering")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isNoContent());

		this.mockMvc.perform(get("/api/v1/realms/acme/users/" + aliceId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.roles", hasSize(0)))
				.andExpect(jsonPath("$.groups", hasSize(0)));

		// Cross-realm userId MUST return 404
		User globexUser = this.userService.create(this.globexRealm.id(), "bob", "bob@globex.test", "Bob", "Jones");
		this.mockMvc.perform(get("/api/v1/realms/acme/users/" + globexUser.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isNotFound())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		this.mockMvc.perform(delete("/api/v1/realms/acme/users/" + globexUser.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isNotFound());

		// Audit log actor format check
		List<AuditLog> pwLogs = this.auditLogService
				.findPageByRealm(this.acmeRealm.id(), AuditAction.USER_PASSWORD_RESET.name(), 0, 10)
				.items();
		assertThat(pwLogs).hasSize(1);
		assertThat(pwLogs.getFirst().actorUserId()).isNull();
		assertThat(pwLogs.getFirst().actorUsername()).isEqualTo("client:acme:acme-p2-admin");
		assertThat(pwLogs.getFirst().details()).doesNotContain(nextPassword);

		// Delete user
		this.mockMvc.perform(delete("/api/v1/realms/acme/users/" + aliceId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isNoContent());

		this.mockMvc.perform(get("/api/v1/realms/acme/users/" + aliceId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isNotFound());
	}

	@Test
	void sessionsListingAndRevocationScopedToRealmAndUser() throws Exception {
		String acmeToken = obtainClientCredentialsToken(
				"acme",
				this.acmeAdminClient.client().clientId(),
				this.acmeAdminClient.rawClientSecret(),
				AdminApiScopes.READ + " " + AdminApiScopes.WRITE
		);

		User alice = this.userService.create(this.acmeRealm.id(), "sess-alice", "sa@acme.test", "Alice", null);
		User bob = this.userService.create(this.acmeRealm.id(), "sess-bob", "sb@acme.test", "Bob", null);
		UserSession s1 = this.userSessionService.recordSession(
				this.acmeRealm.id(), alice.id(), "raw-http-session-1", "10.0.0.1", "TestBrowser/1.0");
		UserSession s2 = this.userSessionService.recordSession(
				this.acmeRealm.id(), alice.id(), "raw-http-session-2", "10.0.0.2", "TestBrowser/2.0");
		UserSession bobSession = this.userSessionService.recordSession(
				this.acmeRealm.id(), bob.id(), "raw-http-session-bob", "10.0.0.3", "BobBrowser");

		// List sessions (must not expose raw HTTP session cookie ID)
		MvcResult listResult = this.mockMvc.perform(get("/api/v1/realms/acme/users/" + alice.id() + "/sessions")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$", hasSize(2)))
				.andReturn();
		assertThat(listResult.getResponse().getContentAsString())
				.doesNotContain("raw-http-session-1")
				.doesNotContain("raw-http-session-2");

		// Attempting to revoke Bob's session under Alice's path returns 404 and does NOT revoke Bob's session
		this.mockMvc.perform(delete("/api/v1/realms/acme/users/" + alice.id() + "/sessions/" + bobSession.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isNotFound());
		assertThat(this.userSessionService.findActiveByUser(this.acmeRealm.id(), bob.id())).hasSize(1);

		// Revoke single session for Alice
		this.mockMvc.perform(delete("/api/v1/realms/acme/users/" + alice.id() + "/sessions/" + s1.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isNoContent());

		this.mockMvc.perform(get("/api/v1/realms/acme/users/" + alice.id() + "/sessions")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$", hasSize(1)))
				.andExpect(jsonPath("$[0].id").value(s2.id().toString()));

		// Revoke all remaining sessions for Alice
		this.mockMvc.perform(delete("/api/v1/realms/acme/users/" + alice.id() + "/sessions")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isNoContent());

		this.mockMvc.perform(get("/api/v1/realms/acme/users/" + alice.id() + "/sessions")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$", hasSize(0)));
	}

	@Test
	void identityProvidersCrudPreservesSecretOnOmittedPatchAndNeverReturnsSecrets() throws Exception {
		String acmeToken = obtainClientCredentialsToken(
				"acme",
				this.acmeAdminClient.client().clientId(),
				this.acmeAdminClient.rawClientSecret(),
				AdminApiScopes.READ + " " + AdminApiScopes.WRITE
		);

		String rawSecret = "super-secret-idp-credential-xyz";
		MvcResult createdResult = this.mockMvc.perform(post("/api/v1/realms/acme/identity-providers")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "preset": "google",
								  "alias": "google",
								  "displayName": "Google SSO",
								  "enabled": true,
								  "clientId": "google-client-id-1",
								  "clientSecret": "%s",
								  "autoCreateUsers": true
								}
								""".formatted(rawSecret)))
				.andExpect(status().isCreated())
				.andExpect(header().string(HttpHeaders.LOCATION, "/api/v1/realms/acme/identity-providers/google"))
				.andExpect(jsonPath("$.alias").value("google"))
				.andExpect(jsonPath("$.clientSecretConfigured").value(true))
				.andExpect(jsonPath("$.clientSecret").doesNotExist())
				.andExpect(jsonPath("$.encryptedClientSecret").doesNotExist())
				.andReturn();
		assertThat(createdResult.getResponse().getContentAsString()).doesNotContain(rawSecret);

		// GET list & single never return secret
		MvcResult getResult = this.mockMvc.perform(get("/api/v1/realms/acme/identity-providers/google")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.displayName").value("Google SSO"))
				.andExpect(jsonPath("$.clientSecretConfigured").value(true))
				.andReturn();
		assertThat(getResult.getResponse().getContentAsString()).doesNotContain(rawSecret);

		// PATCH without clientSecret preserves encrypted secret
		this.mockMvc.perform(patch("/api/v1/realms/acme/identity-providers/google")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"displayName":"Google Workspace","enabled":false}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.displayName").value("Google Workspace"))
				.andExpect(jsonPath("$.enabled").value(false))
				.andExpect(jsonPath("$.clientSecretConfigured").value(true));

		IdentityProvider stored = this.identityProviderService.getByAlias(this.acmeRealm.id(), "google");
		assertThat(this.identityProviderService.decryptClientSecret(stored)).isEqualTo(rawSecret);

		// DELETE
		this.mockMvc.perform(delete("/api/v1/realms/acme/identity-providers/google")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isNoContent());

		this.mockMvc.perform(get("/api/v1/realms/acme/identity-providers/google")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isNotFound());
	}

	@Test
	void smtpGetAndPutPreservesPasswordWhenOmittedAndNeverReturnsPassword() throws Exception {
		String acmeToken = obtainClientCredentialsToken(
				"acme",
				this.acmeAdminClient.client().clientId(),
				this.acmeAdminClient.rawClientSecret(),
				AdminApiScopes.READ + " " + AdminApiScopes.WRITE
		);

		// Default settings
		this.mockMvc.perform(get("/api/v1/realms/acme/smtp")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.enabled").value(false))
				.andExpect(jsonPath("$.port").value(587))
				.andExpect(jsonPath("$.passwordConfigured").value(false));

		// PUT with password
		String smtpSecret = "smtp-top-secret-pass";
		MvcResult putResult = this.mockMvc.perform(put("/api/v1/realms/acme/smtp")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "enabled": true,
								  "host": "smtp.acme.test",
								  "port": 587,
								  "username": "mailer@acme.test",
								  "password": "%s",
								  "fromAddress": "noreply@acme.test",
								  "fromName": "Acme Auth",
								  "starttlsEnabled": true,
								  "sslEnabled": false
								}
								""".formatted(smtpSecret)))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.enabled").value(true))
				.andExpect(jsonPath("$.host").value("smtp.acme.test"))
				.andExpect(jsonPath("$.passwordConfigured").value(true))
				.andExpect(jsonPath("$.password").doesNotExist())
				.andReturn();
		assertThat(putResult.getResponse().getContentAsString()).doesNotContain(smtpSecret);

		// PUT without password preserves existing encrypted password
		this.mockMvc.perform(put("/api/v1/realms/acme/smtp")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "enabled": true,
								  "host": "smtp2.acme.test",
								  "port": 2525,
								  "username": "mailer@acme.test",
								  "fromAddress": "noreply@acme.test",
								  "fromName": "Acme Auth Updated",
								  "starttlsEnabled": true,
								  "sslEnabled": false
								}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.host").value("smtp2.acme.test"))
				.andExpect(jsonPath("$.passwordConfigured").value(true));

		RealmSmtpSettings stored = this.realmSmtpService.getOrDefaults(this.acmeRealm.id());
		assertThat(this.realmSmtpService.decryptPassword(stored)).contains(smtpSecret);
	}

	@Test
	void auditLogsPaginationAndFilteringByActionActorAndTimeRange() throws Exception {
		String acmeToken = obtainClientCredentialsToken(
				"acme",
				this.acmeAdminClient.client().clientId(),
				this.acmeAdminClient.rawClientSecret(),
				AdminApiScopes.READ + " " + AdminApiScopes.WRITE
		);

		Instant before = Instant.now().minusSeconds(5);
		this.auditLogService.record(
				this.acmeRealm.id(), null, "client:acme:acme-p2-admin",
				AuditAction.ROLE_CREATED, "ROLE", "r1", "127.0.0.1", "test", "dev");
		this.auditLogService.record(
				this.acmeRealm.id(), null, "human-admin",
				AuditAction.USER_CREATED, "USER", "u1", "127.0.0.1", "test", "alice");
		// Cross-realm log must never appear in acme
		this.auditLogService.record(
				this.globexRealm.id(), null, "client:globex:other",
				AuditAction.ROLE_CREATED, "ROLE", "r2", "127.0.0.1", "test", "globex-role");
		Instant after = Instant.now().plusSeconds(5);

		this.mockMvc.perform(get("/api/v1/realms/acme/audit-logs")
						.param("action", AuditAction.ROLE_CREATED.name())
						.param("actor", "client:acme:acme-p2-admin")
						.param("from", before.toString())
						.param("to", after.toString())
						.param("size", "250")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.pageSize").value(100))
				.andExpect(jsonPath("$.totalItems").value(1))
				.andExpect(jsonPath("$.items[0].action").value("ROLE_CREATED"))
				.andExpect(jsonPath("$.items[0].actorUsername").value("client:acme:acme-p2-admin"));
	}

	@Test
	void exportJsonYamlAndImportWithStrategyAndSlugMismatchRejection() throws Exception {
		String acmeToken = obtainClientCredentialsToken(
				"acme",
				this.acmeAdminClient.client().clientId(),
				this.acmeAdminClient.rawClientSecret(),
				AdminApiScopes.READ + " " + AdminApiScopes.WRITE
		);

		this.roleService.create(this.acmeRealm.id(), "exported-role", "Exported");
		this.realmSmtpService.saveSettings(
				this.acmeRealm.id(), true, "smtp.acme.test", 587, "user", "never-export-smtp-secret",
				"noreply@acme.test", "Acme", true, false);

		// Export JSON
		MvcResult jsonExport = this.mockMvc.perform(get("/api/v1/realms/acme/export")
						.param("format", "json")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.CONTENT_DISPOSITION, containsString("attachment")))
				.andExpect(header().string(HttpHeaders.CONTENT_DISPOSITION, containsString("acme-export.json")))
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
				.andReturn();
		String exportedJson = jsonExport.getResponse().getContentAsString();
		assertThat(exportedJson)
				.contains("exported-role")
				.doesNotContain("never-export-smtp-secret")
				.doesNotContain(this.acmeAdminClient.rawClientSecret());

		// Export YAML
		MvcResult yamlExport = this.mockMvc.perform(get("/api/v1/realms/acme/export")
						.param("format", "yaml")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.CONTENT_DISPOSITION, containsString("acme-export.yaml")))
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
				.andReturn();
		assertThat(yamlExport.getResponse().getContentAsString()).contains("slug: acme");

		// Import YAML with SKIP_EXISTING adds new role without overwriting existing
		String importYaml = """
				formatVersion: 1
				realm:
				  slug: acme
				  displayName: Acme Corp
				  enabled: true
				  roles:
				    - name: exported-role
				      description: Changed Description
				    - name: imported-role
				      description: Added via API
				""";
		this.mockMvc.perform(post("/api/v1/realms/acme/import")
						.param("strategy", "SKIP_EXISTING")
						.contentType("application/yaml")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken)
						.content(importYaml))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.realmSlug").value("acme"))
				.andExpect(jsonPath("$.strategy").value("SKIP_EXISTING"))
				.andExpect(jsonPath("$.createdCount").value(1));

		assertThat(this.roleService.findByName(this.acmeRealm.id(), "imported-role")).isPresent();
		assertThat(this.roleService.findByName(this.acmeRealm.id(), "exported-role").orElseThrow().description())
				.isEqualTo("Exported");

		// Import JSON with UPSERT updates existing role description
		String importJson = """
				{
				  "formatVersion": 1,
				  "realm": {
				    "slug": "acme",
				    "displayName": "Acme Corp",
				    "enabled": true,
				    "roles": [
				      {"name": "exported-role", "description": "Upserted Description"}
				    ]
				  }
				}
				""";
		this.mockMvc.perform(post("/api/v1/realms/acme/import")
						.param("strategy", "UPSERT")
						.contentType(MediaType.APPLICATION_JSON)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken)
						.content(importJson))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.strategy").value("UPSERT"))
				.andExpect(jsonPath("$.updatedCount").value(2));

		assertThat(this.roleService.findByName(this.acmeRealm.id(), "exported-role").orElseThrow().description())
				.isEqualTo("Upserted Description");

		// Reject mismatched realm slug so non-master token cannot import into another realm
		String mismatchedImportJson = """
				{
				  "formatVersion": 1,
				  "realm": {
				    "slug": "globex",
				    "displayName": "Hijacked Globex",
				    "enabled": true,
				    "roles": [
				      {"name": "hijacked-role", "description": "Should not be created"}
				    ]
				  }
				}
				""";
		this.mockMvc.perform(post("/api/v1/realms/acme/import")
						.param("strategy", "UPSERT")
						.contentType(MediaType.APPLICATION_JSON)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken)
						.content(mismatchedImportJson))
				.andExpect(status().isBadRequest())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		assertThat(this.roleService.findByName(this.globexRealm.id(), "hijacked-role")).isEmpty();

		// Cross-realm access with acme token to globex export is rejected with 403
		this.mockMvc.perform(get("/api/v1/realms/globex/export")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isForbidden());

		// Audit logs recorded for export and import
		assertThat(this.auditLogService.findPageByRealm(this.acmeRealm.id(), AuditAction.REALM_EXPORTED.name(), 0, 10).items())
				.hasSize(2);
		assertThat(this.auditLogService.findPageByRealm(this.acmeRealm.id(), AuditAction.REALM_IMPORTED.name(), 0, 10).items())
				.hasSize(2);
	}

	@Test
	@SuppressWarnings("unchecked")
	void openApiSpecExposesOnlyApiV1PathsAndPreservesGlobalStrictCsp() throws Exception {
		MvcResult apiDocsResult = this.mockMvc.perform(get("/v3/api-docs"))
				.andExpect(status().isOk())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
				.andExpect(jsonPath("$.openapi").isNotEmpty())
				.andExpect(jsonPath("$.info.title").value("Warden Admin REST API"))
				.andExpect(jsonPath("$.components.securitySchemes.bearerAuth.type").value("http"))
				.andExpect(jsonPath("$.components.securitySchemes.oauth2.type").value("oauth2"))
				.andReturn();

		Map<String, Object> spec = parseJson(apiDocsResult.getResponse().getContentAsString());
		Map<String, Object> paths = (Map<String, Object>) spec.get("paths");
		assertThat(paths).isNotEmpty();

		Set<String> pathKeys = paths.keySet();
		assertThat(pathKeys).allSatisfy(path -> assertThat(path).startsWith("/api/v1/"));
		assertThat(pathKeys).noneMatch(path -> path.startsWith("/admin") || path.startsWith("/realms"));
		assertThat(pathKeys).contains(
				"/api/v1/realms/{realm}/users",
				"/api/v1/realms/{realm}/users/{userId}/sessions",
				"/api/v1/realms/{realm}/identity-providers",
				"/api/v1/realms/{realm}/smtp",
				"/api/v1/realms/{realm}/audit-logs",
				"/api/v1/realms/{realm}/export",
				"/api/v1/realms/{realm}/import"
		);

		// Verify login page still enforces strict script-src 'self' CSP (never loosened; omits form-action 'self' for OAuth2 redirects)
		this.mockMvc.perform(get("/realms/master/login"))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", SecurityConfiguration.OAUTH2_CONTENT_SECURITY_POLICY))
				.andExpect(header().string("Content-Security-Policy", not(containsString("script-src 'self' 'unsafe-inline'"))));
	}

	private OAuth2ClientWithSecret createServiceClient(UUID realmId, String clientId, List<String> scopes) {
		return this.clientService.create(
				realmId,
				clientId,
				new OAuth2ClientSettings(
						clientId,
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						scopes,
						false,
						false,
						900,
						2_592_000
				)
		);
	}

	private String obtainClientCredentialsToken(
			String realmSlug,
			String clientId,
			String clientSecret,
			String scopes
	) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/" + realmSlug + "/oauth2/token")
						.with(httpBasic(clientId, clientSecret))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", scopes))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> body = parseJson(result.getResponse().getContentAsString());
		String accessToken = (String) body.get("access_token");
		assertThat(accessToken).isNotBlank();
		return accessToken;
	}

	private static Map<String, Object> parseJson(String json) {
		return JSON_MAPPER.readValue(json, MAP_TYPE);
	}

}
