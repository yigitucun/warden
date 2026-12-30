package com.yigitucun.warden.organization;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationConnection;
import com.yigitucun.warden.client.domain.ClientConnectionType;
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
class OrganizationApiIntegrationTest extends AbstractIntegrationTest {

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
	private GroupService groupService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private IdentityProviderService identityProviderService;

	@Autowired
	private OrganizationService organizationService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm acmeRealm;
	private Realm globexRealm;
	private OAuth2ClientWithSecret acmeRwClient;
	private OAuth2ClientWithSecret acmeReadOnlyClient;
	private String rwToken;
	private String roToken;

	@BeforeEach
	void setUp() throws Exception {
		realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");

		acmeRwClient = createServiceClient(acmeRealm.id(), "acme-org-rw", List.of(AdminApiScopes.READ, AdminApiScopes.WRITE));
		acmeReadOnlyClient = createServiceClient(acmeRealm.id(), "acme-org-ro", List.of(AdminApiScopes.READ));

		rwToken = obtainToken("acme", "acme-org-rw", acmeRwClient.rawClientSecret(),
				AdminApiScopes.READ + " " + AdminApiScopes.WRITE);
		roToken = obtainToken("acme", "acme-org-ro", acmeReadOnlyClient.rawClientSecret(), AdminApiScopes.READ);
	}

	@AfterEach
	void tearDown() {
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				jdbcClient.sql("DELETE FROM oauth2_authorizations WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				jdbcClient.sql("DELETE FROM organizations WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				jdbcClient.sql("DELETE FROM groups WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				jdbcClient.sql("DELETE FROM realm_identity_providers WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				userService.findAllByRealm(realm.id())
						.forEach(user -> userService.delete(realm.id(), user.id()));
				realmService.delete(realm.id());
			}
		}
	}

	@Test
	void enforcesScopeAndRealmIsolationAndSupportsLiteralM2mAnyRoute() throws Exception {
		// Read-only token can list organizations and m2m-any
		mockMvc.perform(get("/api/v1/realms/acme/organizations")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + roToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalItems").value(0));

		// Read-only token cannot mutate
		mockMvc.perform(post("/api/v1/realms/acme/organizations")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + roToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"name":"blocked","displayName":"Blocked Org"}
								"""))
				.andExpect(status().isForbidden());

		// Cross-realm access denied
		mockMvc.perform(get("/api/v1/realms/globex/organizations")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isForbidden());

		// Literal /m2m-any route resolves cleanly without colliding with /{orgId}
		mockMvc.perform(get("/api/v1/realms/acme/organizations/m2m-any")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[0].clientId").exists());

		mockMvc.perform(put("/api/v1/realms/acme/organizations/m2m-any/" + acmeRwClient.client().clientId())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"allowAnyOrgM2m":true}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.allowAnyOrgM2m").value(true));

		List<AuditLog> anyOrgM2mLogs = auditLogService.findPageByRealm(
				acmeRealm.id(), AuditAction.ANY_ORGANIZATION_M2M_ACCESS_UPDATED.name(), 0, 5).items();
		assertThat(anyOrgM2mLogs).isNotEmpty();
		assertThat(anyOrgM2mLogs.getFirst().targetType()).isEqualTo("CLIENT");
	}

	@Test
	void rejectsRealmDisabledConnectionsViaRestApiAndAdminUiWith422() throws Exception {
		Organization org = organizationService.create(acmeRealm.id(), "disabled-conn-api", "Disabled Conn API");
		setRealmPasskeysEnabled(acmeRealm.id(), false);

		// REST API: adding PASSKEY when realm has passkeys disabled (true or false) -> 422
		mockMvc.perform(post("/api/v1/realms/acme/organizations/" + org.publicId() + "/connections")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"connectionType":"PASSKEY","enabled":true}
								"""))
				.andExpect(status().isUnprocessableContent());
		mockMvc.perform(post("/api/v1/realms/acme/organizations/" + org.publicId() + "/connections")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"connectionType":"PASSKEY","enabled":false}
								"""))
				.andExpect(status().isUnprocessableContent());

		// REST API: adding enabled disabled IdP -> 422
		IdentityProvider idp = identityProviderService.create(
				acmeRealm.id(), IdentityProviderType.GOOGLE, "Disabled Google", false,
				"google-disabled-id", "secret", "openid email profile", true);
		mockMvc.perform(post("/api/v1/realms/acme/organizations/" + org.publicId() + "/connections")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"connectionType\":\"IDP\",\"idpId\":\"" + idp.id() + "\",\"enabled\":true}"))
				.andExpect(status().isUnprocessableContent());

		// Seed stale enabled PASSKEY by enabling in realm first, then disabling in realm
		setRealmPasskeysEnabled(acmeRealm.id(), true);
		OrganizationConnection stalePasskey = organizationService.addConnection(
				acmeRealm.id(), org.id(), ClientConnectionType.PASSKEY, null, true);
		setRealmPasskeysEnabled(acmeRealm.id(), false);

		// REST API: PATCH enabled=true -> 422; PATCH enabled=false -> 200; DELETE -> 204
		mockMvc.perform(patch("/api/v1/realms/acme/organizations/" + org.publicId() + "/connections/" + stalePasskey.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"enabled\":true}"))
				.andExpect(status().isUnprocessableContent());
		mockMvc.perform(patch("/api/v1/realms/acme/organizations/" + org.publicId() + "/connections/" + stalePasskey.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"enabled\":false}"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.enabled").value(false));
		mockMvc.perform(delete("/api/v1/realms/acme/organizations/" + org.publicId() + "/connections/" + stalePasskey.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isNoContent());

		// Admin UI: login as master admin and verify POST add/toggle return 422
		Realm master = realmService.getByName(Realm.MASTER_NAME);
		Role adminRole = roleService.getOrCreate(master.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = userService.findByUsername(master.id(), "org-qa-admin")
				.orElseGet(() -> userService.create(master.id(), "org-qa-admin", "org-qa-admin@master.test", "Org", "Admin"));
		String adminPw = "correct-horse-battery-staple";
		credentialService.setPassword(master.id(), admin.id(), adminPw);
		roleService.assignRoleToUser(master.id(), admin.id(), adminRole.id());

		MvcResult loginResult = mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", "org-qa-admin")
						.param("password", adminPw))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();

		mockMvc.perform(post("/admin/realms/acme/organizations/" + org.publicId() + "/connections")
						.cookie(sessionCookie)
						.with(csrf())
						.param("connectionType", "PASSKEY")
						.param("enabled", "true"))
				.andExpect(status().isUnprocessableContent());

		setRealmPasskeysEnabled(acmeRealm.id(), true);
		OrganizationConnection staleAdminPasskey = organizationService.addConnection(
				acmeRealm.id(), org.id(), ClientConnectionType.PASSKEY, null, true);
		setRealmPasskeysEnabled(acmeRealm.id(), false);

		mockMvc.perform(post("/admin/realms/acme/organizations/" + org.publicId()
						+ "/connections/" + staleAdminPasskey.id() + "/toggle")
						.cookie(sessionCookie)
						.with(csrf())
						.param("enabled", "true"))
				.andExpect(status().isUnprocessableContent());

		// Also verify Admin UI candidates endpoint returns 200 and clean markup
		mockMvc.perform(get("/admin/realms/acme/organizations/" + org.publicId() + "/members/candidates")
						.cookie(sessionCookie)
						.param("q", ""))
				.andExpect(status().isOk());

		// Clean up temporary master test admin
		userService.delete(master.id(), admin.id());
	}

	private void setRealmPasskeysEnabled(UUID realmId, boolean enabled) {
		Realm r = realmService.getById(realmId);
		realmService.updateSecurityPolicy(
				realmId,
				r.passwordMinLength(),
				r.passwordRequireUppercase(),
				r.passwordRequireLowercase(),
				r.passwordRequireDigit(),
				r.passwordRequireSpecial(),
				r.bruteForceEnabled(),
				r.maxLoginFailures(),
				r.lockoutDurationSeconds(),
				r.mfaRequired(),
				enabled
		);
	}

	@Test
	void exercisesFullOrganizationRestLifecycleAndRecordsAuditActions() throws Exception {
		User alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		User hank = userService.create(globexRealm.id(), "hank", "hank@globex.test", "Hank", "Scorpio");
		Group eng = groupService.create(acmeRealm.id(), "engineering", "Engineering");
		groupService.addMember(acmeRealm.id(), eng.id(), alice.id());
		OAuth2Client webApp = clientService.create(
				acmeRealm.id(), "acme-web",
				OAuth2ClientSettings.presetFor("Acme Web", OAuth2ApplicationType.REGULAR_WEB, true)).client();

		// Create org
		MvcResult createdResult = mockMvc.perform(post("/api/v1/realms/acme/organizations")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"name":"acme-labs","displayName":"Acme Labs"}
								"""))
				.andExpect(status().isCreated())
				.andExpect(header().exists(HttpHeaders.LOCATION))
				.andExpect(jsonPath("$.publicId").isString())
				.andExpect(jsonPath("$.name").value("acme-labs"))
				.andReturn();
		Map<String, Object> createdOrg = parseJson(createdResult.getResponse().getContentAsString());
		String orgPublicId = (String) createdOrg.get("publicId");
		String orgId = (String) createdOrg.get("id");

		// Get by publicId and by slug
		mockMvc.perform(get("/api/v1/realms/acme/organizations/" + orgPublicId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.id").value(orgId));
		mockMvc.perform(get("/api/v1/realms/acme/organizations/acme-labs")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.publicId").value(orgPublicId));

		// Update org
		mockMvc.perform(patch("/api/v1/realms/acme/organizations/" + orgPublicId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"displayName":"Acme Research Labs"}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.displayName").value("Acme Research Labs"));

		// Branding rejects unsafe URL with 422 ProblemDetail
		mockMvc.perform(put("/api/v1/realms/acme/organizations/" + orgPublicId + "/branding")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"logoUrl":"javascript:alert(1)","primaryColor":"#112233"}
								"""))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		// Branding valid update
		mockMvc.perform(put("/api/v1/realms/acme/organizations/" + orgPublicId + "/branding")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"logoUrl":"https://cdn.acme.test/logo.svg","primaryColor":"#112233","pageBackgroundColor":"#fafafa"}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.primaryColor").value("#112233"));

		// Metadata upsert, replace, 26th rejected
		mockMvc.perform(put("/api/v1/realms/acme/organizations/" + orgPublicId + "/metadata/plan")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"value":"enterprise"}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.plan").value("enterprise"));

		Map<String, String> tooManyMeta = new LinkedHashMap<>();
		for (int i = 1; i <= 26; i++) {
			tooManyMeta.put("k" + i, "v" + i);
		}
		mockMvc.perform(put("/api/v1/realms/acme/organizations/" + orgPublicId + "/metadata")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content(JSON_MAPPER.writeValueAsString(tooManyMeta)))
				.andExpect(status().isUnprocessableContent());

		// Roles CRUD
		MvcResult roleResult = mockMvc.perform(post("/api/v1/realms/acme/organizations/" + orgPublicId + "/roles")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"name":"owner","description":"Org owner"}
								"""))
				.andExpect(status().isCreated())
				.andReturn();
		String roleId = (String) parseJson(roleResult.getResponse().getContentAsString()).get("id");

		mockMvc.perform(patch("/api/v1/realms/acme/organizations/" + orgPublicId + "/roles/" + roleId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"description":"Updated owner"}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.description").value("Updated owner"));

		// Cross-realm member rejected
		mockMvc.perform(post("/api/v1/realms/acme/organizations/" + orgPublicId + "/members")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"userId\":\"" + hank.id() + "\"}"))
				.andExpect(status().isNotFound());

		// Add member with role & update roles
		mockMvc.perform(post("/api/v1/realms/acme/organizations/" + orgPublicId + "/members")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"userId\":\"" + alice.id() + "\",\"roleIds\":[\"" + roleId + "\"]}"))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.effectiveRoles[0]").value("owner"));

		// Link group & set roles
		mockMvc.perform(post("/api/v1/realms/acme/organizations/" + orgPublicId + "/groups")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"groupId\":\"" + eng.id() + "\"}"))
				.andExpect(status().isCreated());
		mockMvc.perform(put("/api/v1/realms/acme/organizations/" + orgPublicId + "/groups/" + eng.id() + "/roles")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"roleIds\":[\"" + roleId + "\"]}"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.orgRoles[0].name").value("owner"));

		// Connections add/toggle/remove
		MvcResult connResult = mockMvc.perform(post("/api/v1/realms/acme/organizations/" + orgPublicId + "/connections")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"connectionType":"PASSWORD","enabled":true}
								"""))
				.andExpect(status().isCreated())
				.andReturn();
		String connId = (String) parseJson(connResult.getResponse().getContentAsString()).get("id");

		mockMvc.perform(post("/api/v1/realms/acme/organizations/" + orgPublicId + "/connections")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"connectionType":"PASSWORD","enabled":true}
								"""))
				.andExpect(status().isConflict());

		mockMvc.perform(patch("/api/v1/realms/acme/organizations/" + orgPublicId + "/connections/" + connId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"enabled":false}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.enabled").value(false));

		mockMvc.perform(delete("/api/v1/realms/acme/organizations/" + orgPublicId + "/connections/" + connId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isNoContent());

		// Applications policy & add/remove
		mockMvc.perform(put("/api/v1/realms/acme/organizations/" + orgPublicId + "/applications/policy")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"thirdPartyAccessPolicy":"ALLOW","perAppAccessEnabled":true}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.thirdPartyAccessPolicy").value("ALLOW"))
				.andExpect(jsonPath("$.perAppAccessEnabled").value(true));

		mockMvc.perform(post("/api/v1/realms/acme/organizations/" + orgPublicId + "/applications")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"clientId\":\"" + webApp.clientId() + "\"}"))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.assignedApplications[0].clientId").value("acme-web"));

		mockMvc.perform(delete("/api/v1/realms/acme/organizations/" + orgPublicId + "/applications/" + webApp.clientId())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isNoContent());

		// M2M grant/revoke (rejects non-M2M client with 422)
		mockMvc.perform(put("/api/v1/realms/acme/organizations/" + orgPublicId + "/m2m-access/" + webApp.clientId())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isUnprocessableContent());

		mockMvc.perform(put("/api/v1/realms/acme/organizations/" + orgPublicId + "/m2m-access/" + acmeRwClient.client().clientId())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.explicitGrant").value(true));

		mockMvc.perform(delete("/api/v1/realms/acme/organizations/" + orgPublicId + "/m2m-access/" + acmeRwClient.client().clientId())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isNoContent());

		// Cleanup deletions
		mockMvc.perform(delete("/api/v1/realms/acme/organizations/" + orgPublicId + "/members/" + alice.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isNoContent());
		mockMvc.perform(delete("/api/v1/realms/acme/organizations/" + orgPublicId + "/groups/" + eng.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isNoContent());
		mockMvc.perform(delete("/api/v1/realms/acme/organizations/" + orgPublicId + "/roles/" + roleId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isNoContent());
		mockMvc.perform(delete("/api/v1/realms/acme/organizations/" + orgPublicId + "/metadata/plan")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isNoContent());
		mockMvc.perform(delete("/api/v1/realms/acme/organizations/" + orgPublicId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isNoContent());

		// Verify all mutations recorded audit actions
		for (AuditAction action : List.of(
				AuditAction.ORGANIZATION_CREATED,
				AuditAction.ORGANIZATION_UPDATED,
				AuditAction.ORGANIZATION_BRANDING_UPDATED,
				AuditAction.ORGANIZATION_METADATA_UPDATED,
				AuditAction.ORGANIZATION_ROLE_CREATED,
				AuditAction.ORGANIZATION_ROLE_UPDATED,
				AuditAction.ORGANIZATION_ROLE_DELETED,
				AuditAction.ORGANIZATION_MEMBER_ADDED,
				AuditAction.ORGANIZATION_MEMBER_REMOVED,
				AuditAction.ORGANIZATION_GROUP_LINKED,
				AuditAction.ORGANIZATION_GROUP_ROLES_UPDATED,
				AuditAction.ORGANIZATION_GROUP_UNLINKED,
				AuditAction.ORGANIZATION_CONNECTION_ADDED,
				AuditAction.ORGANIZATION_CONNECTION_TOGGLED,
				AuditAction.ORGANIZATION_CONNECTION_REMOVED,
				AuditAction.ORGANIZATION_APPLICATION_POLICY_UPDATED,
				AuditAction.ORGANIZATION_APPLICATION_ADDED,
				AuditAction.ORGANIZATION_APPLICATION_REMOVED,
				AuditAction.ORGANIZATION_M2M_ACCESS_GRANTED,
				AuditAction.ORGANIZATION_M2M_ACCESS_REVOKED,
				AuditAction.ORGANIZATION_DELETED
		)) {
			assertAuditActionRecorded(action);
		}
	}

	private void assertAuditActionRecorded(AuditAction action) {
		List<AuditLog> logs = auditLogService.findPageByRealm(acmeRealm.id(), action.name(), 0, 5).items();
		assertThat(logs).as("Expected audit log for %s", action).isNotEmpty();
	}

	private OAuth2ClientWithSecret createServiceClient(UUID realmId, String clientId, List<String> scopes) {
		return clientService.create(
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

	private String obtainToken(String realmSlug, String clientId, String clientSecret, String scopes) throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/" + realmSlug + "/oauth2/token")
						.with(httpBasic(clientId, clientSecret))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", scopes))
				.andExpect(status().isOk())
				.andReturn();
		return (String) parseJson(result.getResponse().getContentAsString()).get("access_token");
	}

	private static Map<String, Object> parseJson(String json) {
		return JSON_MAPPER.readValue(json, MAP_TYPE);
	}

}
