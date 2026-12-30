package com.yigitucun.warden.permission;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.ClaimTemplateRule;
import com.yigitucun.warden.client.domain.ClaimTemplateSource;
import com.yigitucun.warden.client.domain.ClaimTemplateTarget;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.permission.application.PermissionAlreadyExistsException;
import com.yigitucun.warden.permission.application.PermissionService;
import com.yigitucun.warden.permission.domain.Permission;
import com.yigitucun.warden.realmconfig.application.RealmConfigDocument;
import com.yigitucun.warden.realmconfig.application.RealmConfigException;
import com.yigitucun.warden.realmconfig.application.RealmExportFormat;
import com.yigitucun.warden.realmconfig.application.RealmExportService;
import com.yigitucun.warden.realmconfig.application.RealmImportService;
import com.yigitucun.warden.realmconfig.application.RealmImportStrategy;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleNotFoundException;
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
import org.springframework.dao.DataIntegrityViolationException;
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
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class RolePermissionsIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "Admin-Perm-Password-123!";
	private static final String USER_PASSWORD = "User-Perm-Password-123!";
	private static final String REDIRECT_URI = "https://app.perm.test/callback";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final Pattern INLINE_SCRIPT_PATTERN =
			Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_EVENT_HANDLER_PATTERN =
			Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_STYLE_PATTERN =
			Pattern.compile("\\sstyle\\s*=", Pattern.CASE_INSENSITIVE);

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
	private GroupService groupService;

	@Autowired
	private PermissionService permissionService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private JwkKeyService jwkKeyService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private RealmExportService realmExportService;

	@Autowired
	private RealmImportService realmImportService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;
	private Role billingRole;
	private Role supportRole;
	private Group opsGroup;
	private OAuth2ClientWithSecret webClient;
	private OAuth2ClientWithSecret m2mClient;

	@BeforeEach
	void setUp() {
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		Role masterAdminRole = this.roleService.findByName(this.masterRealm.id(), "ADMIN")
				.orElseGet(() -> this.roleService.create(this.masterRealm.id(), "ADMIN", "Admin role"));
		User admin = this.userService.findByUsername(this.masterRealm.id(), "admin")
				.orElseGet(() -> this.userService.create(this.masterRealm.id(), "admin", "admin@warden.local", "Admin", "User"));
		this.credentialService.setPassword(this.masterRealm.id(), admin.id(), ADMIN_PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), admin.id(), masterAdminRole.id());

		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		this.globexRealm = this.realmService.create("globex", "Globex Corp");

		this.alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		this.userService.setEmailVerified(this.acmeRealm.id(), this.alice.id(), true);
		this.credentialService.setPassword(this.acmeRealm.id(), this.alice.id(), USER_PASSWORD);

		this.billingRole = this.roleService.create(this.acmeRealm.id(), "BILLING_ADMIN", "Billing admin");
		this.supportRole = this.roleService.create(this.acmeRealm.id(), "SUPPORT", "Support team");
		this.opsGroup = this.groupService.create(this.acmeRealm.id(), "ops", "Operations");

		this.webClient = this.clientService.create(this.acmeRealm.id(), "perm-web", new OAuth2ClientSettings(
				"Perm Web",
				List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
				List.of(REDIRECT_URI),
				List.of(),
				List.of("openid", "profile", "email"),
				true,
				false,
				900,
				3600
		));

		this.m2mClient = this.clientService.create(this.acmeRealm.id(), "perm-m2m", new OAuth2ClientSettings(
				"Perm M2M",
				List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
				List.of(),
				List.of(),
				List.of(AdminApiScopes.READ, AdminApiScopes.WRITE),
				false,
				false,
				900,
				3600
		));
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM role_permissions").update();
		this.jdbcClient.sql("DELETE FROM permissions").update();
		this.jdbcClient.sql("DELETE FROM user_roles").update();
		this.jdbcClient.sql("DELETE FROM group_roles").update();
		this.jdbcClient.sql("DELETE FROM user_groups").update();
		this.roleRepository.deleteAll();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM oauth2_authorizations WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM groups WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :id").param("id", realm.id()).update();
				this.userService.findAllByRealm(realm.id()).forEach(user -> {
					this.credentialService.deleteAllForUser(realm.id(), user.id());
					this.userService.delete(realm.id(), user.id());
				});
				this.realmService.delete(realm.id());
			}
		}
		this.userService.findAllByRealm(this.masterRealm.id()).forEach(user -> {
			this.credentialService.deleteAllForUser(this.masterRealm.id(), user.id());
			this.userService.delete(this.masterRealm.id(), user.id());
		});
	}

	@Test
	void enforcesCrossRealmIsolationDuplicateRejectionAndCascadeDelete() {
		Permission billingWrite = this.permissionService.create(this.acmeRealm.id(), "BILLING:WRITE", "Write billing");
		assertThat(billingWrite.name()).isEqualTo("billing:write");

		// Duplicate name in same realm rejected (case-insensitive after normalization)
		assertThatThrownBy(() -> this.permissionService.create(this.acmeRealm.id(), "billing:write", "dup"))
				.isInstanceOf(PermissionAlreadyExistsException.class);

		// Same name allowed in another realm
		Permission globexPerm = this.permissionService.create(this.globexRealm.id(), "billing:write", "Globex write");
		Role globexRole = this.roleService.create(this.globexRealm.id(), "GLOBEX_ADMIN", "Globex admin");

		// Service layer rejects cross-realm assignment
		assertThatThrownBy(() -> this.permissionService.assignPermissionToRole(
				this.acmeRealm.id(), this.billingRole.id(), globexPerm.id()))
				.isInstanceOf(com.yigitucun.warden.permission.application.PermissionNotFoundException.class);
		assertThatThrownBy(() -> this.permissionService.assignPermissionToRole(
				this.acmeRealm.id(), globexRole.id(), billingWrite.id()))
				.isInstanceOf(RoleNotFoundException.class);

		// DB composite FK also blocks cross-realm rows
		assertThatThrownBy(() -> this.jdbcClient.sql("""
				INSERT INTO role_permissions (realm_id, role_id, permission_id)
				VALUES (:realmId, :roleId, :permissionId)
				""")
				.param("realmId", this.acmeRealm.id())
				.param("roleId", this.billingRole.id())
				.param("permissionId", globexPerm.id())
				.update())
				.isInstanceOf(DataIntegrityViolationException.class);

		// Assign & idempotent re-assign
		assertThat(this.permissionService.assignPermissionToRole(
				this.acmeRealm.id(), this.billingRole.id(), billingWrite.id())).isTrue();
		assertThat(this.permissionService.assignPermissionToRole(
				this.acmeRealm.id(), this.billingRole.id(), billingWrite.id())).isFalse();
		assertThat(this.permissionService.countRolesWithPermission(this.acmeRealm.id(), billingWrite.id())).isEqualTo(1);

		// Deleting permission cascades role_permissions
		this.permissionService.delete(this.acmeRealm.id(), billingWrite.id());
		assertThat(this.permissionService.findPermissionNamesByRole(this.acmeRealm.id(), this.billingRole.id())).isEmpty();

		// Deleting role cascades role_permissions
		Permission invoicesRead = this.permissionService.create(this.acmeRealm.id(), "invoices:read", "Read invoices");
		this.permissionService.assignPermissionToRole(this.acmeRealm.id(), this.supportRole.id(), invoicesRead.id());
		this.roleService.delete(this.acmeRealm.id(), this.supportRole.id());
		assertThat(this.permissionService.countRolesWithPermission(this.acmeRealm.id(), invoicesRead.id())).isZero();
	}

	@Test
	void resolvesEffectivePermissionsAsSortedDeduplicatedUnionAndUpdatesImmediately() {
		Permission pRead = this.permissionService.create(this.acmeRealm.id(), "invoices:read", null);
		Permission pWrite = this.permissionService.create(this.acmeRealm.id(), "billing:write", null);
		Permission pManage = this.permissionService.create(this.acmeRealm.id(), "projects.manage", null);

		// Direct role has invoices:read + billing:write
		this.permissionService.assignPermissionToRole(this.acmeRealm.id(), this.billingRole.id(), pRead.id());
		this.permissionService.assignPermissionToRole(this.acmeRealm.id(), this.billingRole.id(), pWrite.id());
		// Group role shares invoices:read (for dedup) + projects.manage
		this.permissionService.assignPermissionToRole(this.acmeRealm.id(), this.supportRole.id(), pRead.id());
		this.permissionService.assignPermissionToRole(this.acmeRealm.id(), this.supportRole.id(), pManage.id());
		this.groupService.addRole(this.acmeRealm.id(), this.opsGroup.id(), this.supportRole.id());

		assertThat(this.permissionService.findEffectivePermissionNamesByUser(this.acmeRealm.id(), this.alice.id())).isEmpty();

		this.roleService.assignRoleToUser(this.acmeRealm.id(), this.alice.id(), this.billingRole.id());
		assertThat(this.permissionService.findEffectivePermissionNamesByUser(this.acmeRealm.id(), this.alice.id()))
				.containsExactly("billing:write", "invoices:read");

		this.groupService.addMember(this.acmeRealm.id(), this.opsGroup.id(), this.alice.id());
		assertThat(this.permissionService.findEffectivePermissionNamesByUser(this.acmeRealm.id(), this.alice.id()))
				.containsExactly("billing:write", "invoices:read", "projects.manage");

		// Removing direct role immediately removes billing:write, keeps shared invoices:read from group
		this.roleService.removeRoleFromUser(this.acmeRealm.id(), this.alice.id(), this.billingRole.id());
		assertThat(this.permissionService.findEffectivePermissionNamesByUser(this.acmeRealm.id(), this.alice.id()))
				.containsExactly("invoices:read", "projects.manage");

		// Removing from group clears remaining permissions immediately
		this.groupService.removeMember(this.acmeRealm.id(), this.opsGroup.id(), this.alice.id());
		assertThat(this.permissionService.findEffectivePermissionNamesByUser(this.acmeRealm.id(), this.alice.id())).isEmpty();
	}

	@Test
	void accessTokenOmitsPermissionsWhenEmptyAndEmitsAcrossSigningAlgorithms() throws Exception {
		// 0 permissions: omitted from BOTH access_token and id_token
		TokenPair emptyTokens = issueAuthCodeTokens("acme", this.webClient, "alice", USER_PASSWORD);
		assertThat(emptyTokens.accessClaims().getClaim("permissions")).isNull();
		assertThat(emptyTokens.idClaims().getClaim("permissions")).isNull();

		// Assign effective permissions via direct role + group inheritance
		Permission pBilling = this.permissionService.create(this.acmeRealm.id(), "billing:write", "Write billing");
		Permission pProjects = this.permissionService.create(this.acmeRealm.id(), "projects.manage", "Manage projects");
		this.permissionService.assignPermissionToRole(this.acmeRealm.id(), this.billingRole.id(), pBilling.id());
		this.permissionService.assignPermissionToRole(this.acmeRealm.id(), this.supportRole.id(), pProjects.id());
		this.roleService.assignRoleToUser(this.acmeRealm.id(), this.alice.id(), this.billingRole.id());
		this.groupService.addRole(this.acmeRealm.id(), this.opsGroup.id(), this.supportRole.id());
		this.groupService.addMember(this.acmeRealm.id(), this.opsGroup.id(), this.alice.id());

		// Verify across RS256, ES256, EdDSA
		for (String alg : List.of("RS256", "ES256", "EdDSA")) {
			this.jwkKeyService.rotateKey(this.acmeRealm.id(), alg);
			TokenPair tokens = issueAuthCodeTokens("acme", this.webClient, "alice", USER_PASSWORD);
			assertThat(tokens.accessJwt().getHeader().getAlgorithm().getName()).isEqualTo(alg);
			assertThat(tokens.accessClaims().getStringListClaim("permissions"))
					.containsExactly("billing:write", "projects.manage");
			// Default ID token MUST NOT include "permissions"
			assertThat(tokens.idClaims().getClaim("permissions")).isNull();
		}
	}

	@Test
	void claimTemplateUserPermissionsMapsToTokensAndSkipsClientCredentials() throws Exception {
		Permission pRead = this.permissionService.create(this.acmeRealm.id(), "invoices:read", null);
		Permission pWrite = this.permissionService.create(this.acmeRealm.id(), "billing:write", null);
		this.permissionService.assignPermissionToRole(this.acmeRealm.id(), this.billingRole.id(), pRead.id());
		this.permissionService.assignPermissionToRole(this.acmeRealm.id(), this.billingRole.id(), pWrite.id());
		this.roleService.assignRoleToUser(this.acmeRealm.id(), this.alice.id(), this.billingRole.id());

		List<ClaimTemplateRule> rules = List.of(
				new ClaimTemplateRule("perms", ClaimTemplateSource.USER_PERMISSIONS, null, null, ClaimTemplateTarget.BOTH),
				new ClaimTemplateRule("id_only_perms", ClaimTemplateSource.USER_PERMISSIONS, null, null, ClaimTemplateTarget.ID_TOKEN),
				new ClaimTemplateRule("access_only_perms", ClaimTemplateSource.USER_PERMISSIONS, null, null, ClaimTemplateTarget.ACCESS_TOKEN),
				new ClaimTemplateRule("env", ClaimTemplateSource.STATIC, null, "prod", ClaimTemplateTarget.ACCESS_TOKEN)
		);
		this.clientService.updateClaimTemplates(this.acmeRealm.id(), this.webClient.client().id(), rules);
		this.clientService.updateClaimTemplates(this.acmeRealm.id(), this.m2mClient.client().id(), List.of(
				new ClaimTemplateRule("perms", ClaimTemplateSource.USER_PERMISSIONS, null, null, ClaimTemplateTarget.ACCESS_TOKEN),
				new ClaimTemplateRule("env", ClaimTemplateSource.STATIC, null, "m2m", ClaimTemplateTarget.ACCESS_TOKEN)
		));

		TokenPair userTokens = issueAuthCodeTokens("acme", this.webClient, "alice", USER_PASSWORD);
		assertThat(userTokens.accessClaims().getStringListClaim("perms"))
				.containsExactly("billing:write", "invoices:read");
		assertThat(userTokens.accessClaims().getStringListClaim("access_only_perms"))
				.containsExactly("billing:write", "invoices:read");
		assertThat(userTokens.accessClaims().getClaim("id_only_perms")).isNull();
		assertThat(userTokens.idClaims().getStringListClaim("perms"))
				.containsExactly("billing:write", "invoices:read");
		assertThat(userTokens.idClaims().getStringListClaim("id_only_perms"))
				.containsExactly("billing:write", "invoices:read");
		assertThat(userTokens.idClaims().getClaim("access_only_perms")).isNull();
		assertThat(userTokens.idClaims().getClaim("permissions")).isNull();

		// M2M client_credentials skips USER_PERMISSIONS cleanly while still applying STATIC rule
		String m2mToken = obtainAdminApiToken("acme", this.m2mClient);
		JWTClaimsSet m2mClaims = SignedJWT.parse(m2mToken).getJWTClaimsSet();
		assertThat(m2mClaims.getClaim("perms")).isNull();
		assertThat(m2mClaims.getClaim("permissions")).isNull();
		assertThat(m2mClaims.getStringClaim("env")).isEqualTo("m2m");

		// ClaimTemplateRule targeting "permissions" overrides cleanly without crashing
		this.clientService.updateClaimTemplates(this.acmeRealm.id(), this.webClient.client().id(), List.of(
				new ClaimTemplateRule("permissions", ClaimTemplateSource.STATIC, null, "override-val", ClaimTemplateTarget.ACCESS_TOKEN)
		));
		TokenPair overridden = issueAuthCodeTokens("acme", this.webClient, "alice", USER_PASSWORD);
		assertThat(overridden.accessClaims().getStringClaim("permissions")).isEqualTo("override-val");
	}

	@Test
	void adminRestApiAndAuditEventsWorkEndToEnd() throws Exception {
		String apiToken = obtainAdminApiToken("acme", this.m2mClient);

		// Create permission (normalized to lowercase)
		MvcResult createRes = this.mockMvc.perform(post("/api/v1/realms/acme/permissions")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"name\":\"REPORTS:EXPORT\",\"description\":\"Export reports\"}"))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.name").value("reports:export"))
				.andExpect(jsonPath("$.roleCount").value(0))
				.andReturn();
		String permId = JSON_MAPPER.readTree(createRes.getResponse().getContentAsString()).get("id").asString();

		// Duplicate -> 409
		this.mockMvc.perform(post("/api/v1/realms/acme/permissions")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"name\":\"reports:export\",\"description\":\"dup\"}"))
				.andExpect(status().isConflict());

		// Patch description
		this.mockMvc.perform(patch("/api/v1/realms/acme/permissions/" + permId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"description\":\"Export CSV/PDF reports\"}"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.description").value("Export CSV/PDF reports"));

		// Assign to role by role ID
		this.mockMvc.perform(post("/api/v1/realms/acme/roles/" + this.billingRole.id() + "/permissions")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"permissions\":[\"reports:export\"]}"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.permissions[0]").value("reports:export"));

		// List role permissions
		this.mockMvc.perform(get("/api/v1/realms/acme/roles/" + this.billingRole.id() + "/permissions")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[0].name").value("reports:export"));

		// Assign role to user and verify effectivePermissions on UserResponse and /users/{id}/permissions
		this.roleService.assignRoleToUser(this.acmeRealm.id(), this.alice.id(), this.billingRole.id());
		this.mockMvc.perform(get("/api/v1/realms/acme/users/" + this.alice.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.effectivePermissions[0]").value("reports:export"));
		this.mockMvc.perform(get("/api/v1/realms/acme/users/" + this.alice.id() + "/permissions")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[0]").value("reports:export"));

		// Revoke from role
		this.mockMvc.perform(delete("/api/v1/realms/acme/roles/" + this.billingRole.id() + "/permissions/" + permId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken))
				.andExpect(status().isNoContent());

		// Cross-realm forbidden
		this.mockMvc.perform(get("/api/v1/realms/globex/permissions")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken))
				.andExpect(status().isForbidden());

		// Delete permission
		this.mockMvc.perform(delete("/api/v1/realms/acme/permissions/" + permId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken))
				.andExpect(status().isNoContent());

		// Audit actions emitted
		assertThat(this.auditLogService.findPageByRealm(this.acmeRealm.id(), AuditAction.PERMISSION_CREATED.name(), 0, 10).items()).hasSize(1);
		assertThat(this.auditLogService.findPageByRealm(this.acmeRealm.id(), AuditAction.PERMISSION_UPDATED.name(), 0, 10).items()).hasSize(1);
		assertThat(this.auditLogService.findPageByRealm(this.acmeRealm.id(), AuditAction.ROLE_PERMISSION_ASSIGNED.name(), 0, 10).items()).hasSize(1);
		assertThat(this.auditLogService.findPageByRealm(this.acmeRealm.id(), AuditAction.ROLE_PERMISSION_REVOKED.name(), 0, 10).items()).hasSize(1);
		assertThat(this.auditLogService.findPageByRealm(this.acmeRealm.id(), AuditAction.PERMISSION_DELETED.name(), 0, 10).items()).hasSize(1);
	}

	@Test
	void adminUiPagesEnforceStrictCspAndRenderEffectivePermissions() throws Exception {
		Cookie adminCookie = loginMasterAdmin();

		// Create permission via Admin UI
		this.mockMvc.perform(post("/admin/realms/acme/permissions")
						.cookie(adminCookie)
						.with(csrf())
						.param("name", "invoices:read")
						.param("description", "Read invoices"))
				.andExpect(status().is3xxRedirection());

		Permission invoicesRead = this.permissionService.getByName(this.acmeRealm.id(), "invoices:read");

		// Permissions list page
		String permHtml = this.mockMvc.perform(get("/admin/realms/acme/permissions").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(result -> assertStrictCsp(result.getResponse().getContentAsString()))
				.andReturn().getResponse().getContentAsString();
		assertThat(permHtml).contains("invoices:read").contains("Read invoices");

		// Assign permission to role via Role detail page
		this.mockMvc.perform(post("/admin/realms/acme/roles/" + this.billingRole.id() + "/permissions")
						.cookie(adminCookie)
						.with(csrf())
						.param("permissionIds", invoicesRead.id().toString()))
				.andExpect(status().is3xxRedirection());

		String roleDetailHtml = this.mockMvc.perform(
						get("/admin/realms/acme/roles/" + this.billingRole.id()).cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(result -> assertStrictCsp(result.getResponse().getContentAsString()))
				.andReturn().getResponse().getContentAsString();
		assertThat(roleDetailHtml).contains("invoices:read");

		// Assign role to user via group inheritance and verify User detail Roles tab renders Effective Permissions
		this.groupService.addRole(this.acmeRealm.id(), this.opsGroup.id(), this.billingRole.id());
		this.groupService.addMember(this.acmeRealm.id(), this.opsGroup.id(), this.alice.id());

		String userRolesHtml = this.mockMvc.perform(
						get("/admin/realms/acme/users/" + this.alice.id() + "?tab=roles").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(result -> assertStrictCsp(result.getResponse().getContentAsString()))
				.andReturn().getResponse().getContentAsString();
		assertThat(userRolesHtml).contains("data-effective-permissions").contains("invoices:read");

		// Claim Templates tab exposes USER_PERMISSIONS
		this.mockMvc.perform(get("/admin/realms/acme/clients/" + this.webClient.client().id() + "?tab=claim-templates")
						.cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(result -> {
					String html = result.getResponse().getContentAsString();
					assertStrictCsp(html);
					assertThat(html).contains("USER_PERMISSIONS");
				});
	}

	@Test
	void realmExportImportRoundTripsPermissionsAndPreservesLegacyCompatibility() throws Exception {
		Permission pRead = this.permissionService.create(this.acmeRealm.id(), "invoices:read", "Read invoices");
		Permission pWrite = this.permissionService.create(this.acmeRealm.id(), "billing:write", "Write billing");
		this.permissionService.assignPermissionToRole(this.acmeRealm.id(), this.billingRole.id(), pRead.id());
		this.permissionService.assignPermissionToRole(this.acmeRealm.id(), this.billingRole.id(), pWrite.id());

		String json = this.realmExportService.export(this.acmeRealm.id(), RealmExportFormat.JSON);
		JsonNode root = JSON_MAPPER.readTree(json);
		assertThat(root.path("realm").path("permissions")).hasSize(2);

		// Import into fresh realm slug
		String reTargeted = json.replace("\"slug\" : \"acme\"", "\"slug\" : \"acme-copy\"")
				.replace("\"slug\":\"acme\"", "\"slug\":\"acme-copy\"");
		this.realmImportService.importConfig(reTargeted, RealmExportFormat.JSON, RealmImportStrategy.CREATE_ONLY);

		Realm copyRealm = this.realmService.getByName("acme-copy");
		Role copyRole = this.roleService.findByName(copyRealm.id(), "BILLING_ADMIN").orElseThrow();
		assertThat(this.permissionService.findPermissionNamesByRole(copyRealm.id(), copyRole.id()))
				.containsExactly("billing:write", "invoices:read");

		// Legacy export JSON without "permissions" imports cleanly
		String legacyJson = """
				{
				  "formatVersion": 1,
				  "realm": {
				    "slug": "legacy-perm",
				    "displayName": "Legacy",
				    "roles": [
				      { "name": "VIEWER", "description": "Read only" }
				    ]
				  }
				}
				""";
		this.realmImportService.importConfig(legacyJson, RealmExportFormat.JSON, RealmImportStrategy.CREATE_ONLY);
		Realm legacyRealm = this.realmService.getByName("legacy-perm");
		assertThat(this.permissionService.findAllByRealm(legacyRealm.id())).isEmpty();
		assertThat(this.roleService.findByName(legacyRealm.id(), "VIEWER")).isPresent();

		// Invalid role permission reference fails loudly
		String brokenJson = """
				{
				  "formatVersion": 1,
				  "realm": {
				    "slug": "broken-perm",
				    "displayName": "Broken",
				    "roles": [
				      { "name": "ADMIN", "description": "Oops", "permissions": ["nonexistent:perm"] }
				    ]
				  }
				}
				""";
		assertThatThrownBy(() -> this.realmImportService.importConfig(
				brokenJson, RealmExportFormat.JSON, RealmImportStrategy.CREATE_ONLY))
				.isInstanceOf(RealmConfigException.class)
				.hasMessageContaining("nonexistent:perm");
	}

	private void assertStrictCsp(String html) {
		assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find()).as("No inline <script> allowed").isFalse();
		assertThat(INLINE_EVENT_HANDLER_PATTERN.matcher(html).find()).as("No inline on*= handler allowed").isFalse();
		assertThat(INLINE_STYLE_PATTERN.matcher(html).find()).as("No inline style= attribute allowed").isFalse();
	}

	private Cookie loginMasterAdmin() throws Exception {
		MvcResult loginPage = this.mockMvc.perform(get("/realms/master/login"))
				.andExpect(status().isOk())
				.andReturn();
		Cookie initCookie = loginPage.getResponse().getCookie("SESSION");
		MvcResult loginResult = this.mockMvc.perform(post("/realms/master/login")
						.cookie(initCookie)
						.with(csrf())
						.param("username", "admin")
						.param("password", ADMIN_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		return loginResult.getResponse().getCookie("SESSION");
	}

	private String obtainAdminApiToken(String realmSlug, OAuth2ClientWithSecret client) throws Exception {
		MvcResult tokenResult = this.mockMvc.perform(post("/realms/" + realmSlug + "/oauth2/token")
						.with(httpBasic(client.client().clientId(), client.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ + " " + AdminApiScopes.WRITE))
				.andExpect(status().isOk())
				.andReturn();
		return JSON_MAPPER.readTree(tokenResult.getResponse().getContentAsString()).get("access_token").asString();
	}

	private TokenPair issueAuthCodeTokens(
			String realmSlug,
			OAuth2ClientWithSecret client,
			String username,
			String password
	) throws Exception {
		String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk_" + UUID.randomUUID().toString().replace("-", "");
		String challenge = Base64.getUrlEncoder().withoutPadding()
				.encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.UTF_8)));

		MvcResult loginPage = this.mockMvc.perform(get("/realms/" + realmSlug + "/login"))
				.andExpect(status().isOk())
				.andReturn();
		Cookie sessionCookie = loginPage.getResponse().getCookie("SESSION");
		MvcResult loginResult = this.mockMvc.perform(post("/realms/" + realmSlug + "/login")
						.cookie(sessionCookie)
						.with(csrf())
						.param("username", username)
						.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie authedCookie = loginResult.getResponse().getCookie("SESSION");
		if (authedCookie == null) {
			authedCookie = sessionCookie;
		}

		MvcResult authorizeResult = this.mockMvc.perform(get("/realms/" + realmSlug + "/oauth2/authorize")
						.cookie(authedCookie)
						.queryParam("response_type", "code")
						.queryParam("client_id", client.client().clientId())
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid profile email")
						.queryParam("state", "state-" + UUID.randomUUID())
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		String location = authorizeResult.getResponse().getRedirectedUrl();
		assertThat(location).isNotNull().contains("code=");
		String code = extractQueryParam(location, "code");

		MvcResult tokenResult = this.mockMvc.perform(post("/realms/" + realmSlug + "/oauth2/token")
						.with(httpBasic(client.client().clientId(), client.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("code", code)
						.param("redirect_uri", REDIRECT_URI)
						.param("code_verifier", verifier))
				.andExpect(status().isOk())
				.andReturn();
		JsonNode json = JSON_MAPPER.readTree(tokenResult.getResponse().getContentAsString());
		SignedJWT accessJwt = SignedJWT.parse(json.get("access_token").asString());
		SignedJWT idJwt = SignedJWT.parse(json.get("id_token").asString());
		return new TokenPair(accessJwt, accessJwt.getJWTClaimsSet(), idJwt, idJwt.getJWTClaimsSet());
	}

	private static String extractQueryParam(String url, String name) {
		String query = URI.create(url).getRawQuery();
		for (String part : query.split("&")) {
			String[] pair = part.split("=", 2);
			if (pair.length == 2 && pair[0].equals(name)) {
				return URLDecoder.decode(pair[1], StandardCharsets.UTF_8);
			}
		}
		throw new AssertionError("Missing query param '" + name + "' in URL: " + url);
	}

	private record TokenPair(
			SignedJWT accessJwt,
			JWTClaimsSet accessClaims,
			SignedJWT idJwt,
			JWTClaimsSet idClaims
	) {
	}

}
