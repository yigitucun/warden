package com.yigitucun.warden.admin.web;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;

import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogPage;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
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
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItems;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class AdminGroupAndOidcClaimsIntegrationTest extends AbstractIntegrationTest {

	private static final String VALID_PASSWORD = "correct-horse-battery-staple";
	private static final String REDIRECT_URI = "https://app.acme.test/callback";
	private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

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
	private OAuth2ClientService clientService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;
	private User globexUser;
	private Role globexRole;

	@BeforeEach
	void setUp() {
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role masterAdminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User masterAdmin = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		credentialService.setPassword(masterRealm.id(), masterAdmin.id(), VALID_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), masterAdmin.id(), masterAdminRole.id());

		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");

		alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		credentialService.setPassword(acmeRealm.id(), alice.id(), VALID_PASSWORD);

		globexUser = userService.create(globexRealm.id(), "hank", "hank@globex.test", "Hank", "Scorpio");
		globexRole = roleService.create(globexRealm.id(), "globex-only", "Globex exclusive");
		jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		jdbcClient.sql("DELETE FROM oauth2_authorization_consents").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
		jdbcClient.sql("DELETE FROM groups").update();
		jwkKeyRepository.deleteAll();
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				roleService.findAllByRealm(realm.id())
						.forEach(role -> roleService.delete(realm.id(), role.id()));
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
		jdbcClient.sql("DELETE FROM roles").update();
	}

	@Test
	void adminGroupsUiLifecycleUserTabsDirectVsInheritedBadgesAndAuditLogs() throws Exception {
		Cookie adminCookie = login("master", "admin");
		Role editorRole = roleService.create(acmeRealm.id(), "editor", "Content editor");
		Role opsRole = roleService.create(acmeRealm.id(), "ops-oncall", "Operations on-call");
		roleService.assignRoleToUser(acmeRealm.id(), alice.id(), editorRole.id());

		// Groups list empty state + sidebar navigation + CSP header
		mockMvc.perform(get("/admin/realms/acme/groups").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andExpect(content().string(containsString("/admin/realms/acme/groups")))
				.andExpect(content().string(containsString("No groups yet")));

		// Create group form renders cleanly
		mockMvc.perform(get("/admin/realms/acme/groups/new").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"create-group-form\"")));

		// Create group via htmx
		MvcResult createResult = mockMvc.perform(post("/admin/realms/acme/groups")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("name", "platform")
						.param("description", "Platform team"))
				.andExpect(status().isOk())
				.andReturn();
		Group platform = groupService.findByName(acmeRealm.id(), "platform").orElseThrow();
		assertThat(createResult.getResponse().getHeader("HX-Redirect"))
				.isEqualTo("/admin/realms/acme/groups/" + platform.id());

		// Duplicate -> 409, invalid -> 422
		mockMvc.perform(post("/admin/realms/acme/groups")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("name", "platform"))
				.andExpect(status().isConflict());
		mockMvc.perform(post("/admin/realms/acme/groups")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("name", "bad group!"))
				.andExpect(status().isUnprocessableContent());

		// Update group settings via htmx
		mockMvc.perform(post("/admin/realms/acme/groups/" + platform.id())
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("name", "platform-eng")
						.param("description", "Platform engineering"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Group settings updated.")));

		// Assign role to group & reject cross-realm role
		mockMvc.perform(post("/admin/realms/acme/groups/" + platform.id() + "/roles")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("roleId", opsRole.id().toString()))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("ops-oncall")));
		mockMvc.perform(post("/admin/realms/acme/groups/" + platform.id() + "/roles")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("roleId", globexRole.id().toString()))
				.andExpect(status().isNotFound());

		// Add member via group detail & reject cross-realm user
		mockMvc.perform(post("/admin/realms/acme/groups/" + platform.id() + "/members")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("userId", alice.id().toString()))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("alice")));
		mockMvc.perform(post("/admin/realms/acme/groups/" + platform.id() + "/members")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("userId", globexUser.id().toString()))
				.andExpect(status().isNotFound());

		// Groups list displays counts (1 member, 1 role) and detail page renders 200
		mockMvc.perform(get("/admin/realms/acme/groups").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("platform-eng")))
				.andExpect(content().string(containsString("Platform engineering")));
		mockMvc.perform(get("/admin/realms/acme/groups/" + platform.id()).cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"group-members-section\"")))
				.andExpect(content().string(containsString("id=\"group-roles-section\"")));

		// User detail Groups tab renders membership and allows remove/re-add
		mockMvc.perform(get("/admin/realms/acme/users/" + alice.id() + "?tab=groups").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"user-groups-section\"")))
				.andExpect(content().string(containsString("platform-eng")));

		// User detail Roles tab visually distinguishes Direct vs Inherited (with source group name)
		mockMvc.perform(get("/admin/realms/acme/users/" + alice.id() + "?tab=roles").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("editor")))
				.andExpect(content().string(containsString("Direct")))
				.andExpect(content().string(containsString("ops-oncall")))
				.andExpect(content().string(containsString("Inherited: platform-eng")));

		// Remove and re-add group via User detail page
		mockMvc.perform(delete("/admin/realms/acme/users/" + alice.id() + "/groups/" + platform.id())
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("not a member of any group")));
		mockMvc.perform(post("/admin/realms/acme/users/" + alice.id() + "/groups")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("groupId", platform.id().toString()))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("platform-eng")));

		// Remove member & role on group detail, then delete group
		mockMvc.perform(delete("/admin/realms/acme/groups/" + platform.id() + "/members/" + alice.id())
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk());
		mockMvc.perform(delete("/admin/realms/acme/groups/" + platform.id() + "/roles/" + opsRole.id())
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk());
		mockMvc.perform(delete("/admin/realms/acme/groups/" + platform.id() + "?view=list")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("No groups yet")));

		// Verify all audit actions were recorded and render in Audit Logs UI
		AuditLogPage auditPage = auditLogService.findPageByRealm(acmeRealm.id(), null, 0, 50);
		assertThat(auditPage.items()).extracting(AuditLog::action).contains(
				AuditAction.GROUP_CREATED.name(),
				AuditAction.GROUP_UPDATED.name(),
				AuditAction.GROUP_ROLE_ASSIGNED.name(),
				AuditAction.GROUP_ROLE_REVOKED.name(),
				AuditAction.GROUP_MEMBER_ADDED.name(),
				AuditAction.GROUP_MEMBER_REMOVED.name(),
				AuditAction.GROUP_DELETED.name()
		);
		mockMvc.perform(get("/admin/realms/acme/audit-logs").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("GROUP_CREATED")))
				.andExpect(content().string(containsString("GROUP_DELETED")));
	}

	@Test
	void tenantGroupWithAdminRoleCannotEscalateToMasterPlatformAdminAndUnauthorizedAccessIsBlocked() throws Exception {
		// Unauthenticated access redirects to master login
		mockMvc.perform(get("/admin/realms/acme/groups"))
				.andExpect(status().is3xxRedirection());

		// Tenant user in 'acme' inherits 'ADMIN' role via an 'acme' group named 'admins'
		Role tenantAdminRole = roleService.create(acmeRealm.id(), Role.ADMIN_ROLE_NAME, "Tenant admin");
		Group tenantAdminsGroup = groupService.create(acmeRealm.id(), "admins", "Tenant admins");
		groupService.addRole(acmeRealm.id(), tenantAdminsGroup.id(), tenantAdminRole.id());
		groupService.addMember(acmeRealm.id(), tenantAdminsGroup.id(), alice.id());

		Cookie aliceTenantSession = login("acme", "alice");

		// Tenant user still MUST NOT access /admin or /admin/realms/acme/groups
		mockMvc.perform(get("/admin").cookie(aliceTenantSession))
				.andExpect(status().isForbidden());
		mockMvc.perform(get("/admin/realms/acme/groups").cookie(aliceTenantSession))
				.andExpect(status().isForbidden());
		mockMvc.perform(post("/admin/realms/acme/groups")
						.cookie(aliceTenantSession)
						.with(csrf())
						.param("name", "unauthorized-group"))
				.andExpect(status().isForbidden());
	}

	@Test
	void oidcDiscoveryAccessTokenIdTokenAndUserInfoEmitGroupsAndEffectiveRolesWithScopeAndClientToggle() throws Exception {
		// Discovery advertises 'groups' scope and 'groups' + 'roles' claims
		mockMvc.perform(get("/realms/acme/.well-known/openid-configuration"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.scopes_supported", hasItems("openid", "profile", "email", "groups")))
				.andExpect(jsonPath("$.claims_supported", hasItems("roles", "groups")));

		// Direct role: viewer; Group roles: devops -> [deployer, viewer], security -> [auditor]
		Role viewer = roleService.create(acmeRealm.id(), "viewer", null);
		Role deployer = roleService.create(acmeRealm.id(), "deployer", null);
		Role auditor = roleService.create(acmeRealm.id(), "auditor", null);
		roleService.assignRoleToUser(acmeRealm.id(), alice.id(), viewer.id());

		Group devops = groupService.create(acmeRealm.id(), "devops", "DevOps");
		Group security = groupService.create(acmeRealm.id(), "security", "Security");
		groupService.addRole(acmeRealm.id(), devops.id(), deployer.id());
		groupService.addRole(acmeRealm.id(), devops.id(), viewer.id());
		groupService.addRole(acmeRealm.id(), security.id(), auditor.id());
		groupService.addMember(acmeRealm.id(), security.id(), alice.id());
		groupService.addMember(acmeRealm.id(), devops.id(), alice.id());

		// Also create a globex group to confirm zero cross-realm leakage
		groupService.create(globexRealm.id(), "globex-secret-group", null);

		OAuth2Client client = clientService.create(acmeRealm.id(), "grafana-oidc", new OAuth2ClientSettings(
				"Grafana",
				List.of(OAuth2ClientService.AUTH_METHOD_NONE),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
				List.of(REDIRECT_URI),
				List.of(),
				List.of("openid", "profile", "groups"),
				true,
				false,
				false,
				900,
				86400
		)).client();

		Cookie aliceCookie = login("acme", "alice");

		// Case 1: Requesting 'openid profile groups' -> groups AND effective roles in Access Token, ID Token, and /userinfo
		JsonNode tokensWithGroupsScope = performPkceTokenExchange(aliceCookie, "grafana-oidc", "openid profile groups");
		String accessTokenStr = tokensWithGroupsScope.get("access_token").asString();
		SignedJWT accessJwt = SignedJWT.parse(accessTokenStr);
		SignedJWT idJwt = SignedJWT.parse(tokensWithGroupsScope.get("id_token").asString());

		assertThat(accessJwt.getJWTClaimsSet().getStringListClaim("roles"))
				.containsExactly("auditor", "deployer", "viewer");
		assertThat(accessJwt.getJWTClaimsSet().getStringListClaim("groups"))
				.containsExactly("devops", "security");

		assertThat(idJwt.getJWTClaimsSet().getStringListClaim("roles"))
				.containsExactly("auditor", "deployer", "viewer");
		assertThat(idJwt.getJWTClaimsSet().getStringListClaim("groups"))
				.containsExactly("devops", "security");

		MvcResult userInfoWithScope = mockMvc.perform(get("/realms/acme/userinfo")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + accessTokenStr))
				.andExpect(status().isOk())
				.andReturn();
		JsonNode userInfoJson1 = OBJECT_MAPPER.readTree(userInfoWithScope.getResponse().getContentAsString());
		assertThat(userInfoJson1.get("sub").asString()).isEqualTo(alice.id().toString());
		assertThat(toStringList(userInfoJson1.get("roles"))).containsExactly("auditor", "deployer", "viewer");
		assertThat(toStringList(userInfoJson1.get("groups"))).containsExactly("devops", "security");

		// Case 2: Requesting 'openid profile' (without 'groups' scope and includeGroupsClaim=false)
		// -> effective 'roles' IS emitted, 'groups' is NOT emitted
		JsonNode tokensWithoutGroupsScope = performPkceTokenExchange(aliceCookie, "grafana-oidc", "openid profile");
		String accessTokenNoGroups = tokensWithoutGroupsScope.get("access_token").asString();
		SignedJWT accessJwtNoGroups = SignedJWT.parse(accessTokenNoGroups);
		SignedJWT idJwtNoGroups = SignedJWT.parse(tokensWithoutGroupsScope.get("id_token").asString());

		assertThat(accessJwtNoGroups.getJWTClaimsSet().getStringListClaim("roles"))
				.containsExactly("auditor", "deployer", "viewer");
		assertThat(accessJwtNoGroups.getJWTClaimsSet().getClaim("groups")).isNull();
		assertThat(idJwtNoGroups.getJWTClaimsSet().getStringListClaim("roles"))
				.containsExactly("auditor", "deployer", "viewer");
		assertThat(idJwtNoGroups.getJWTClaimsSet().getClaim("groups")).isNull();

		MvcResult userInfoWithoutScope = mockMvc.perform(get("/realms/acme/userinfo")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + accessTokenNoGroups))
				.andExpect(status().isOk())
				.andReturn();
		JsonNode userInfoJson2 = OBJECT_MAPPER.readTree(userInfoWithoutScope.getResponse().getContentAsString());
		assertThat(toStringList(userInfoJson2.get("roles"))).containsExactly("auditor", "deployer", "viewer");
		assertThat(userInfoJson2.has("groups")).isFalse();

		// Case 3: Enable 'includeGroupsClaim' on the client via Admin UI form POST, then request only 'openid profile'
		// -> 'groups' IS emitted in Access Token, ID Token, and /userinfo even without 'groups' scope!
		Cookie adminCookie = login("master", "admin");
		mockMvc.perform(get("/admin/realms/acme/clients/" + client.id()).cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Always include groups claim")));
		mockMvc.perform(post("/admin/realms/acme/clients/" + client.id())
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("clientName", "Grafana")
						.param("authenticationMethods", OAuth2ClientService.AUTH_METHOD_NONE)
						.param("grantTypes", OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE)
						.param("redirectUris", REDIRECT_URI)
						.param("scopes", "openid profile")
						.param("requirePkce", "true")
						.param("includeGroupsClaim", "true")
						.param("accessTokenTtlSeconds", "900")
						.param("refreshTokenTtlSeconds", "86400"))
				.andExpect(status().isOk());
		assertThat(clientService.getById(acmeRealm.id(), client.id()).includeGroupsClaim()).isTrue();

		JsonNode tokensWithClientToggle = performPkceTokenExchange(aliceCookie, "grafana-oidc", "openid profile");
		String accessTokenToggled = tokensWithClientToggle.get("access_token").asString();
		SignedJWT accessJwtToggled = SignedJWT.parse(accessTokenToggled);
		SignedJWT idJwtToggled = SignedJWT.parse(tokensWithClientToggle.get("id_token").asString());

		assertThat(accessJwtToggled.getJWTClaimsSet().getStringListClaim("groups"))
				.containsExactly("devops", "security");
		assertThat(idJwtToggled.getJWTClaimsSet().getStringListClaim("groups"))
				.containsExactly("devops", "security");

		MvcResult userInfoWithToggle = mockMvc.perform(get("/realms/acme/userinfo")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + accessTokenToggled))
				.andExpect(status().isOk())
				.andReturn();
		JsonNode userInfoJson3 = OBJECT_MAPPER.readTree(userInfoWithToggle.getResponse().getContentAsString());
		assertThat(toStringList(userInfoJson3.get("groups"))).containsExactly("devops", "security");
	}

	private JsonNode performPkceTokenExchange(Cookie userCookie, String clientId, String scope) throws Exception {
		String codeVerifier = "warden-pkce-verifier-value-with-sufficient-entropy-1234567890";
		String codeChallenge = Base64.getUrlEncoder().withoutPadding()
				.encodeToString(MessageDigest.getInstance("SHA-256")
						.digest(codeVerifier.getBytes(StandardCharsets.US_ASCII)));

		MvcResult authorizeResult = mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(userCookie)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", clientId)
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", scope)
						.queryParam("state", "state-123")
						.queryParam("code_challenge", codeChallenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		String location = authorizeResult.getResponse().getHeader("Location");
		assertThat(location).startsWith(REDIRECT_URI);
		String code = UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("code");
		assertThat(code).isNotBlank();

		MvcResult tokenResult = mockMvc.perform(post("/realms/acme/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("client_id", clientId)
						.param("code", code)
						.param("redirect_uri", REDIRECT_URI)
						.param("code_verifier", codeVerifier))
				.andExpect(status().isOk())
				.andReturn();

		return OBJECT_MAPPER.readTree(tokenResult.getResponse().getContentAsString());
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

	private static List<String> toStringList(JsonNode arrayNode) {
		assertThat(arrayNode).isNotNull();
		assertThat(arrayNode.isArray()).isTrue();
		return arrayNode.valueStream().map(JsonNode::asString).toList();
	}

}
