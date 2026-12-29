package com.yigitucun.warden.api;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.oauth2.infrastructure.AuthorizationServerConfiguration;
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
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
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
class AdminRestApiIntegrationTest extends AbstractIntegrationTest {

	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
	};
	private static final String ADMIN_PASSWORD = "correct-horse-battery-staple";

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private JwkKeyService jwkKeyService;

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
				"master-m2m-admin",
				List.of(AdminApiScopes.READ, AdminApiScopes.WRITE)
		);
		this.acmeAdminClient = createServiceClient(
				this.acmeRealm.id(),
				"acme-m2m-admin",
				List.of(AdminApiScopes.READ, AdminApiScopes.WRITE)
		);
	}

	@AfterEach
	void tearDown() {
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :realmId")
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
		this.userService.findAllByRealm(this.masterRealm.id()).forEach(user -> {
			this.credentialService.deleteAllForUser(this.masterRealm.id(), user.id());
			this.userService.delete(this.masterRealm.id(), user.id());
		});
	}

	@Test
	void unauthenticatedAndSessionCookieRequestsReturn401ProblemDetailWithoutRedirect() throws Exception {
		// Unauthenticated request gets 401 ProblemDetail (no redirect to /login)
		this.mockMvc.perform(get("/api/v1/realms"))
				.andExpect(status().isUnauthorized())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
				.andExpect(header().doesNotExist(HttpHeaders.LOCATION))
				.andExpect(jsonPath("$.status").value(401))
				.andExpect(jsonPath("$.title").value("Unauthorized"))
				.andExpect(jsonPath("$.instance").value("/api/v1/realms"));

		// Even with an authenticated master admin session cookie, /api/v1/** MUST reject with 401
		Role adminRole = this.roleService.getOrCreate(this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = this.userService.create(
				this.masterRealm.id(), "api-cookie-admin", "cookie@master.test", "Cookie", "Admin");
		this.credentialService.setPassword(this.masterRealm.id(), admin.id(), ADMIN_PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), admin.id(), adminRole.id());

		MvcResult loginResult = this.mockMvc.perform(post("/realms/master/login")
						.param("username", "api-cookie-admin")
						.param("password", ADMIN_PASSWORD)
						.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();

		this.mockMvc.perform(get("/api/v1/realms").cookie(sessionCookie))
				.andExpect(status().isUnauthorized())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));
	}

	@Test
	void invalidSignatureExpiredUnsignedWrongIssuerAndDisabledRealmTokensAreRejectedWith401() throws Exception {
		RSAKey masterSigningKey = (RSAKey) this.jwkKeyService.getActiveSigningJwk(this.masterRealm.id());
		Instant now = Instant.now();

		// 1. Expired token signed by valid master key
		String expiredToken = signJwt(
				masterSigningKey,
				"http://localhost/realms/master",
				"master-m2m-admin",
				now.minusSeconds(300),
				now.minusSeconds(60),
				AdminApiScopes.READ
		);
		this.mockMvc.perform(get("/api/v1/realms")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + expiredToken))
				.andExpect(status().isUnauthorized())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		// 2. Token signed by a rogue RSA key not in Warden's JWK set
		RSAKey rogueKey = generateRogueRsaKey();
		String rogueToken = signJwt(
				rogueKey,
				"http://localhost/realms/master",
				"master-m2m-admin",
				now.minusSeconds(10),
				now.plusSeconds(300),
				AdminApiScopes.READ
		);
		this.mockMvc.perform(get("/api/v1/realms")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rogueToken))
				.andExpect(status().isUnauthorized())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		// 3. Unsigned PlainJWT (alg: none)
		String unsignedToken = new PlainJWT(new JWTClaimsSet.Builder()
				.issuer("http://localhost/realms/master")
				.subject("master-m2m-admin")
				.claim(AuthorizationServerConfiguration.CLIENT_ID_CLAIM, "master-m2m-admin")
				.claim(AuthorizationServerConfiguration.GRANT_TYPE_CLAIM, OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS)
				.claim("scope", AdminApiScopes.READ)
				.expirationTime(Date.from(now.plusSeconds(300)))
				.build()).serialize();
		this.mockMvc.perform(get("/api/v1/realms")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + unsignedToken))
				.andExpect(status().isUnauthorized())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		// 4. Wrong/unknown issuer
		String wrongIssuerToken = signJwt(
				masterSigningKey,
				"http://localhost/realms/does-not-exist",
				"master-m2m-admin",
				now.minusSeconds(10),
				now.plusSeconds(300),
				AdminApiScopes.READ
		);
		this.mockMvc.perform(get("/api/v1/realms")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + wrongIssuerToken))
				.andExpect(status().isUnauthorized())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		// 5. Cross-signed issuer (acme key claiming master issuer)
		RSAKey acmeSigningKey = (RSAKey) this.jwkKeyService.getActiveSigningJwk(this.acmeRealm.id());
		String crossSignedToken = signJwt(
				acmeSigningKey,
				"http://localhost/realms/master",
				"master-m2m-admin",
				now.minusSeconds(10),
				now.plusSeconds(300),
				AdminApiScopes.READ
		);
		this.mockMvc.perform(get("/api/v1/realms")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + crossSignedToken))
				.andExpect(status().isUnauthorized())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		// 6. Token from a realm that is subsequently disabled
		String acmeToken = obtainClientCredentialsToken(
				"acme", "acme-m2m-admin", this.acmeAdminClient.rawClientSecret(), AdminApiScopes.READ);
		this.realmService.setEnabled(this.acmeRealm.id(), false);
		this.mockMvc.perform(get("/api/v1/realms/acme")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isUnauthorized())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));
	}

	@Test
	void readOnlyTokenAllowsGetAndGets403OnMutations() throws Exception {
		String readOnlyToken = obtainClientCredentialsToken(
				"master", "master-m2m-admin", this.masterAdminClient.rawClientSecret(), AdminApiScopes.READ);

		this.mockMvc.perform(get("/api/v1/realms")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + readOnlyToken))
				.andExpect(status().isOk());

		this.mockMvc.perform(post("/api/v1/realms")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + readOnlyToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"slug": "blocked-realm", "displayName": "Blocked"}
								"""))
				.andExpect(status().isForbidden())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
				.andExpect(jsonPath("$.status").value(403));

		this.mockMvc.perform(patch("/api/v1/realms/acme")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + readOnlyToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"displayName": "Blocked Update"}
								"""))
				.andExpect(status().isForbidden())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		this.mockMvc.perform(delete("/api/v1/realms/acme")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + readOnlyToken))
				.andExpect(status().isForbidden())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));
	}

	@Test
	void nonMasterRealmTokenIsIsolatedToItsOwnRealmAndCannotManageGlobalRealms() throws Exception {
		String acmeToken = obtainClientCredentialsToken(
				"acme",
				"acme-m2m-admin",
				this.acmeAdminClient.rawClientSecret(),
				AdminApiScopes.READ + " " + AdminApiScopes.WRITE
		);

		// Allowed: read & update own realm and its roles
		this.mockMvc.perform(get("/api/v1/realms/acme")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.slug").value("acme"));

		this.mockMvc.perform(post("/api/v1/realms/acme/roles")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"name": "acme-operator", "description": "Created by acme service account"}
								"""))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.name").value("acme-operator"));

		// Forbidden: global realm listing, creation, and deletion
		this.mockMvc.perform(get("/api/v1/realms")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isForbidden())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		this.mockMvc.perform(post("/api/v1/realms")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"slug": "rogue-realm", "displayName": "Rogue"}
								"""))
				.andExpect(status().isForbidden())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		this.mockMvc.perform(delete("/api/v1/realms/globex")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isForbidden())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		this.mockMvc.perform(delete("/api/v1/realms/acme")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isForbidden())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		// Forbidden: accessing another realm (globex or master)
		this.mockMvc.perform(get("/api/v1/realms/globex")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isForbidden())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		this.mockMvc.perform(get("/api/v1/realms/globex/roles")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken))
				.andExpect(status().isForbidden())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		this.mockMvc.perform(post("/api/v1/realms/master/roles")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"name": "pwned", "description": "Must be blocked"}
								"""))
				.andExpect(status().isForbidden())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		// Verify audit log recorded acme service account actor
		List<AuditLog> roleLogs = this.auditLogService
				.findPageByRealm(this.acmeRealm.id(), AuditAction.ROLE_CREATED.name(), 0, 10)
				.items();
		assertThat(roleLogs).hasSize(1);
		assertThat(roleLogs.getFirst().actorUserId()).isNull();
		assertThat(roleLogs.getFirst().actorUsername()).isEqualTo("client:acme:acme-m2m-admin");
	}

	@Test
	void masterTokenManagesRealmsAndProtectsMasterFromDeletionOrDisabling() throws Exception {
		String masterToken = obtainClientCredentialsToken(
				"master",
				"master-m2m-admin",
				this.masterAdminClient.rawClientSecret(),
				AdminApiScopes.READ + " " + AdminApiScopes.WRITE
		);

		// Create child realm with security policy and self-service settings
		this.mockMvc.perform(post("/api/v1/realms")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "slug": "initech",
								  "displayName": "Initech LLC",
								  "securityPolicy": {
								    "passwordMinLength": 12,
								    "passwordRequireUppercase": true,
								    "mfaRequired": true
								  },
								  "selfService": {
								    "registrationEnabled": true,
								    "passwordResetEnabled": true
								  }
								}
								"""))
				.andExpect(status().isCreated())
				.andExpect(header().string(HttpHeaders.LOCATION, "/api/v1/realms/initech"))
				.andExpect(jsonPath("$.slug").value("initech"))
				.andExpect(jsonPath("$.displayName").value("Initech LLC"))
				.andExpect(jsonPath("$.enabled").value(true))
				.andExpect(jsonPath("$.securityPolicy.passwordMinLength").value(12))
				.andExpect(jsonPath("$.securityPolicy.mfaRequired").value(true))
				.andExpect(jsonPath("$.selfService.registrationEnabled").value(true));

		// List realms includes master, acme, globex, initech
		this.mockMvc.perform(get("/api/v1/realms")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[*].slug", hasItem("initech")));

		// Patch realm displayName & enabled
		this.mockMvc.perform(patch("/api/v1/realms/initech")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "displayName": "Initech Corp",
								  "enabled": false
								}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.displayName").value("Initech Corp"))
				.andExpect(jsonPath("$.enabled").value(false));

		// Deleting master realm fails cleanly with 409 ProblemDetail
		this.mockMvc.perform(delete("/api/v1/realms/master")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isConflict())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
				.andExpect(jsonPath("$.detail", containsString("Master realm")));

		// Disabling master realm fails cleanly with 409 ProblemDetail
		this.mockMvc.perform(patch("/api/v1/realms/master")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"enabled": false}
								"""))
				.andExpect(status().isConflict())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		// Delete child realm succeeds
		Realm initech = this.realmService.getByName("initech");
		this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :realmId")
				.param("realmId", initech.id()).update();
		this.mockMvc.perform(delete("/api/v1/realms/initech")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isNoContent());

		assertThat(this.realmService.findByName("initech")).isEmpty();
	}

	@Test
	void fullCrudRoundTripForBrandingForwardAuthRolesGroupsClientsAndErrorHandling() throws Exception {
		String masterToken = obtainClientCredentialsToken(
				"master",
				"master-m2m-admin",
				this.masterAdminClient.rawClientSecret(),
				AdminApiScopes.READ + " " + AdminApiScopes.WRITE
		);

		// --- Branding ---
		this.mockMvc.perform(get("/api/v1/realms/acme/branding")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.customized").value(false));

		this.mockMvc.perform(put("/api/v1/realms/acme/branding")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "displayName": "Acme Identity",
								  "primaryColorLight": "#2563eb",
								  "primaryColorDark": "#60a5fa",
								  "borderRadius": "lg",
								  "supportUrl": "https://support.acme.test"
								}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.displayName").value("Acme Identity"))
				.andExpect(jsonPath("$.primaryColorLight").value("#2563eb"))
				.andExpect(jsonPath("$.customized").value(true));

		this.mockMvc.perform(delete("/api/v1/realms/acme/branding")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isNoContent());

		this.mockMvc.perform(get("/api/v1/realms/acme/branding")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.customized").value(false));

		// --- Forward Auth ---
		this.mockMvc.perform(put("/api/v1/realms/acme/forward-auth")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "enabled": true,
								  "allowedHosts": ["app.acme.test", "*.internal.acme.test"]
								}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.enabled").value(true))
				.andExpect(jsonPath("$.allowedHosts[0]").value("app.acme.test"));

		this.mockMvc.perform(get("/api/v1/realms/acme/forward-auth")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.enabled").value(true));

		// --- Roles ---
		this.mockMvc.perform(post("/api/v1/realms/acme/roles")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"name": "developer", "description": "Initial dev role"}
								"""))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.name").value("developer"));

		// Duplicate role -> 409 Conflict
		this.mockMvc.perform(post("/api/v1/realms/acme/roles")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"name": "developer", "description": "Duplicate"}
								"""))
				.andExpect(status().isConflict())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		this.mockMvc.perform(patch("/api/v1/realms/acme/roles/developer")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"description": "Updated dev role"}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.description").value("Updated dev role"));

		this.mockMvc.perform(get("/api/v1/realms/acme/roles/developer")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.description").value("Updated dev role"));

		// --- Groups + Role Assignment ---
		this.mockMvc.perform(post("/api/v1/realms/acme/groups")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"name": "engineering", "description": "Eng team"}
								"""))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.name").value("engineering"))
				.andExpect(jsonPath("$.roles").isEmpty());

		this.mockMvc.perform(put("/api/v1/realms/acme/groups/engineering/roles/developer")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.roles[0]").value("developer"));

		this.mockMvc.perform(patch("/api/v1/realms/acme/groups/engineering")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"description": "Core engineering team"}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.description").value("Core engineering team"))
				.andExpect(jsonPath("$.roles[0]").value("developer"));

		this.mockMvc.perform(delete("/api/v1/realms/acme/groups/engineering/roles/developer")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isNoContent());

		this.mockMvc.perform(get("/api/v1/realms/acme/groups/engineering")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.roles").isEmpty());

		this.mockMvc.perform(delete("/api/v1/realms/acme/groups/engineering")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isNoContent());

		this.mockMvc.perform(delete("/api/v1/realms/acme/roles/developer")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isNoContent());

		// --- OAuth2 Clients + Secret Rotation ---
		MvcResult clientCreateResult = this.mockMvc.perform(post("/api/v1/realms/acme/clients")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "clientId": "billing-svc",
								  "clientName": "Billing Service",
								  "authenticationMethods": ["client_secret_basic"],
								  "grantTypes": ["client_credentials"],
								  "scopes": ["billing:read", "billing:write"],
								  "accessTokenTtlSeconds": 600,
								  "refreshTokenTtlSeconds": 86400
								}
								"""))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.clientId").value("billing-svc"))
				.andExpect(jsonPath("$.clientSecret").isNotEmpty())
				.andReturn();

		Map<String, Object> createdClientMap = parseJson(clientCreateResult.getResponse().getContentAsString());
		String generatedSecret = (String) createdClientMap.get("clientSecret");
		assertThat(generatedSecret).isNotBlank();

		// GET single and GET list MUST NEVER expose clientSecret or secret hash
		MvcResult getClientResult = this.mockMvc.perform(get("/api/v1/realms/acme/clients/billing-svc")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.clientId").value("billing-svc"))
				.andExpect(jsonPath("$.clientSecret").doesNotExist())
				.andExpect(jsonPath("$.clientSecretHash").doesNotExist())
				.andReturn();
		assertThat(getClientResult.getResponse().getContentAsString()).doesNotContain(generatedSecret);

		MvcResult listClientsResult = this.mockMvc.perform(get("/api/v1/realms/acme/clients")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isOk())
				.andReturn();
		assertThat(listClientsResult.getResponse().getContentAsString())
				.doesNotContain("clientSecret")
				.doesNotContain(generatedSecret);

		// PATCH client
		this.mockMvc.perform(patch("/api/v1/realms/acme/clients/billing-svc")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"clientName": "Billing Service v2", "accessTokenTtlSeconds": 1200}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.clientName").value("Billing Service v2"))
				.andExpect(jsonPath("$.accessTokenTtlSeconds").value(1200))
				.andExpect(jsonPath("$.clientSecret").doesNotExist());

		// Rotate secret returns new secret and invalidates old one
		MvcResult rotateResult = this.mockMvc.perform(post("/api/v1/realms/acme/clients/billing-svc/rotate-secret")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.clientId").value("billing-svc"))
				.andExpect(jsonPath("$.clientSecret").isNotEmpty())
				.andReturn();
		String rotatedSecret = (String) parseJson(rotateResult.getResponse().getContentAsString()).get("clientSecret");
		assertThat(rotatedSecret).isNotBlank().isNotEqualTo(generatedSecret);

		UUID billingClientId = this.clientService.findByClientId(this.acmeRealm.id(), "billing-svc").orElseThrow().id();
		assertThat(this.clientService.verifySecret(this.acmeRealm.id(), billingClientId, generatedSecret)).isFalse();
		assertThat(this.clientService.verifySecret(this.acmeRealm.id(), billingClientId, rotatedSecret)).isTrue();

		this.mockMvc.perform(delete("/api/v1/realms/acme/clients/billing-svc")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isNoContent());

		// --- OAuth2 Clients Application IDs (POST normalization, GET, partial PATCH preservation, validation) ---
		String fpLower = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99";
		String fpUpper = fpLower.toUpperCase(java.util.Locale.ROOT);
		this.mockMvc.perform(post("/api/v1/realms/acme/clients")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "clientId": "mobile-app",
								  "clientName": "Acme Mobile",
								  "applicationType": "NATIVE",
								  "authenticationMethods": ["none"],
								  "grantTypes": ["authorization_code", "refresh_token"],
								  "scopes": ["openid", "profile"],
								  "requirePkce": true,
								  "iosTeamId": "AB12CD34EF",
								  "iosBundleId": "com.acme.mobile",
								  "androidPackageName": "com.acme.mobile",
								  "androidSha256Fingerprints": ["%s", "%s"]
								}
								""".formatted(fpLower, fpUpper)))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.clientId").value("mobile-app"));

		this.mockMvc.perform(get("/api/v1/realms/acme/clients/mobile-app")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.iosTeamId").value("AB12CD34EF"))
				.andExpect(jsonPath("$.iosBundleId").value("com.acme.mobile"))
				.andExpect(jsonPath("$.androidPackageName").value("com.acme.mobile"))
				.andExpect(jsonPath("$.androidSha256Fingerprints.length()").value(1))
				.andExpect(jsonPath("$.androidSha256Fingerprints[0]").value(fpUpper));

		// Partial PATCH without Application IDs must preserve them
		this.mockMvc.perform(patch("/api/v1/realms/acme/clients/mobile-app")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"clientName": "Acme Mobile v2"}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.clientName").value("Acme Mobile v2"))
				.andExpect(jsonPath("$.iosTeamId").value("AB12CD34EF"))
				.andExpect(jsonPath("$.iosBundleId").value("com.acme.mobile"))
				.andExpect(jsonPath("$.androidPackageName").value("com.acme.mobile"))
				.andExpect(jsonPath("$.androidSha256Fingerprints[0]").value(fpUpper));

		// Invalid Team ID and SHA-256 fingerprint rejected with 400 ProblemDetail
		this.mockMvc.perform(patch("/api/v1/realms/acme/clients/mobile-app")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"iosTeamId": "bad-id"}
								"""))
				.andExpect(status().isBadRequest())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		this.mockMvc.perform(patch("/api/v1/realms/acme/clients/mobile-app")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"androidSha256Fingerprints": ["not-a-fingerprint"]}
								"""))
				.andExpect(status().isBadRequest())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		this.mockMvc.perform(delete("/api/v1/realms/acme/clients/mobile-app")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isNoContent());

		// --- 404 & 400 ProblemDetail checks ---
		this.mockMvc.perform(get("/api/v1/realms/unknown-realm")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isNotFound())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
				.andExpect(jsonPath("$.status").value(404));

		this.mockMvc.perform(get("/api/v1/realms/acme/roles/missing-role")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isNotFound())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		this.mockMvc.perform(put("/api/v1/realms/acme/branding")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"primaryColorLight": "not-a-hex-color"}
								"""))
				.andExpect(status().isBadRequest())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
				.andExpect(jsonPath("$.status").value(400));

		this.mockMvc.perform(post("/api/v1/realms/acme/roles")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{not-valid-json"))
				.andExpect(status().isBadRequest())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
				.andExpect(jsonPath("$.detail", not(containsString("Exception"))));

		// Verify audit logs captured master service-account actor on mutations
		List<AuditLog> rotateLogs = this.auditLogService
				.findPageByRealm(this.acmeRealm.id(), AuditAction.CLIENT_SECRET_ROTATED.name(), 0, 10)
				.items();
		assertThat(rotateLogs).hasSize(1);
		assertThat(rotateLogs.getFirst().actorUserId()).isNull();
		assertThat(rotateLogs.getFirst().actorUsername()).isEqualTo("client:master:master-m2m-admin");
	}

	@Test
	void rejectsExternalMissingOrMultiAudienceTokensAndBlocksReservedWardenScopes() throws Exception {
		String masterToken = obtainClientCredentialsToken(
				"master",
				"master-m2m-admin",
				this.masterAdminClient.rawClientSecret(),
				AdminApiScopes.READ + " " + AdminApiScopes.WRITE
		);

		// Legitimate Admin API token MUST carry exact system audience warden:admin-api
		SignedJWT legitimateJwt = SignedJWT.parse(masterToken);
		assertThat(legitimateJwt.getJWTClaimsSet().getAudience()).containsExactly("warden:admin-api");

		// External Resource Server MUST NOT be allowed to register warden:* scope
		this.mockMvc.perform(post("/api/v1/realms/acme/resource-servers")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "identifier": "https://api.acme.test/orders",
								  "name": "Orders API",
								  "scopes": [{"name": "warden:admin:write", "description": "Spoofed"}]
								}
								"""))
				.andExpect(status().isBadRequest())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		RSAKey masterSigningKey = (RSAKey) this.jwkKeyService.getActiveSigningJwk(this.masterRealm.id());
		Instant now = Instant.now();

		for (List<String> badAudience : List.of(
				List.<String>of(),
				List.of("master-m2m-admin"),
				List.of("https://api.acme.test/orders"),
				List.of("warden:admin-api", "https://api.acme.test/orders")
		)) {
			String forgedAudToken = signJwtWithAudience(
					masterSigningKey,
					"http://localhost/realms/master",
					"master-m2m-admin",
					now.minusSeconds(10),
					now.plusSeconds(300),
					AdminApiScopes.READ + " " + AdminApiScopes.WRITE,
					badAudience
			);
			this.mockMvc.perform(get("/api/v1/realms")
							.header(HttpHeaders.AUTHORIZATION, "Bearer " + forgedAudToken))
					.andExpect(status().isUnauthorized())
					.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));
		}
	}

	@Test
	void openApiAndSwaggerUiReturn404WhenDisabledByDefault() throws Exception {
		this.mockMvc.perform(get("/v3/api-docs"))
				.andExpect(status().isNotFound())
				.andExpect(header().doesNotExist(HttpHeaders.LOCATION));

		this.mockMvc.perform(get("/swagger-ui/index.html"))
				.andExpect(status().isNotFound())
				.andExpect(header().doesNotExist(HttpHeaders.LOCATION));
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

	private static String signJwtWithAudience(
			RSAKey signingKey,
			String issuer,
			String clientId,
			Instant issuedAt,
			Instant expiresAt,
			String scope,
			List<String> audience
	) throws Exception {
		JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder()
				.issuer(issuer)
				.subject(clientId)
				.claim(AuthorizationServerConfiguration.CLIENT_ID_CLAIM, clientId)
				.claim(AuthorizationServerConfiguration.GRANT_TYPE_CLAIM, OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS)
				.claim("scope", scope)
				.issueTime(Date.from(issuedAt))
				.expirationTime(Date.from(expiresAt))
				.jwtID(UUID.randomUUID().toString());
		if (audience != null && !audience.isEmpty()) {
			builder.audience(audience);
		}
		SignedJWT jwt = new SignedJWT(
				new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signingKey.getKeyID()).build(),
				builder.build()
		);
		jwt.sign(new RSASSASigner(signingKey));
		return jwt.serialize();
	}

	private static String signJwt(
			RSAKey signingKey,
			String issuer,
			String clientId,
			Instant issuedAt,
			Instant expiresAt,
			String scope
	) throws Exception {
		return signJwtWithAudience(
				signingKey,
				issuer,
				clientId,
				issuedAt,
				expiresAt,
				scope,
				List.of(AdminApiScopes.ADMIN_API_AUDIENCE)
		);
	}

	private static RSAKey generateRogueRsaKey() throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(2048);
		KeyPair keyPair = generator.generateKeyPair();
		return new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
				.privateKey((RSAPrivateKey) keyPair.getPrivate())
				.keyID("rogue-kid")
				.build();
	}

	private static Map<String, Object> parseJson(String json) {
		return JSON_MAPPER.readValue(json, MAP_TYPE);
	}

}
