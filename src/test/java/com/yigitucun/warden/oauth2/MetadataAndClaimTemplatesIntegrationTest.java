package com.yigitucun.warden.oauth2;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.ClaimTemplateRule;
import com.yigitucun.warden.client.domain.ClaimTemplateSource;
import com.yigitucun.warden.client.domain.ClaimTemplateTarget;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.realmconfig.application.RealmConfigDocument;
import com.yigitucun.warden.realmconfig.application.RealmExportFormat;
import com.yigitucun.warden.realmconfig.application.RealmExportService;
import com.yigitucun.warden.realmconfig.application.RealmImportService;
import com.yigitucun.warden.realmconfig.application.RealmImportStrategy;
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
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class MetadataAndClaimTemplatesIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "Admin-Meta-Password-123!";
	private static final String USER_PASSWORD = "User-Meta-Password-123!";
	private static final String PRIVATE_SECRET_VALUE = "cus_super_secret_stripe_999";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final Pattern INLINE_SCRIPT_PATTERN =
			Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_EVENT_HANDLER_PATTERN =
			Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);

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
	private OAuth2ClientService clientService;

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
	private User globexUser;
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

		Role proRole = this.roleService.create(this.acmeRealm.id(), "PRO_USER", "Pro user");
		this.roleService.assignRoleToUser(this.acmeRealm.id(), this.alice.id(), proRole.id());
		Group engGroup = this.groupService.create(this.acmeRealm.id(), "engineering", "Engineering");
		this.groupService.addMember(this.acmeRealm.id(), engGroup.id(), this.alice.id());

		this.globexUser = this.userService.create(this.globexRealm.id(), "bob", "bob@globex.test", "Bob", "Jones");
		this.credentialService.setPassword(this.globexRealm.id(), this.globexUser.id(), USER_PASSWORD);

		this.webClient = this.clientService.create(this.acmeRealm.id(), "acme-web", new OAuth2ClientSettings(
				"Acme Web",
				List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
				List.of("https://app.acme.test/callback"),
				List.of(),
				List.of("openid", "profile", "email"),
				true,
				false,
				900,
				3600
		));

		this.m2mClient = this.clientService.create(this.acmeRealm.id(), "acme-m2m", new OAuth2ClientSettings(
				"Acme M2M",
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
	void userMetadataCrudValidationAndAuditRedactionViaRestApi() throws Exception {
		String apiToken = obtainAdminApiToken("acme", this.m2mClient);

		// Create user with metadata
		String createBody = """
				{
				  "username": "carol",
				  "email": "carol@acme.test",
				  "firstName": "Carol",
				  "lastName": "Danvers",
				  "publicMetadata": {"tier": "pro", "billing": {"plan": "annual"}},
				  "privateMetadata": {"stripe_customer_id": "%s", "internal_flag": true}
				}
				""".formatted(PRIVATE_SECRET_VALUE);

		MvcResult createdResult = this.mockMvc.perform(post("/api/v1/realms/acme/users")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content(createBody))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.publicMetadata.tier").value("pro"))
				.andExpect(jsonPath("$.publicMetadata.billing.plan").value("annual"))
				.andExpect(jsonPath("$.privateMetadata.stripe_customer_id").value(PRIVATE_SECRET_VALUE))
				.andReturn();

		String carolId = JSON_MAPPER.readTree(createdResult.getResponse().getContentAsString()).get("id").asString();

		// PATCH without metadata preserves existing metadata
		this.mockMvc.perform(patch("/api/v1/realms/acme/users/" + carolId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"firstName\":\"Caroline\"}"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.firstName").value("Caroline"))
				.andExpect(jsonPath("$.publicMetadata.tier").value("pro"))
				.andExpect(jsonPath("$.privateMetadata.stripe_customer_id").value(PRIVATE_SECRET_VALUE));

		// Audit log MUST record top-level keys only, NEVER raw private_metadata values
		List<AuditLog> metadataLogs = this.auditLogService
				.findPageByRealm(this.acmeRealm.id(), AuditAction.USER_METADATA_UPDATED.name(), 0, 10)
				.items();
		assertThat(metadataLogs).hasSize(1);
		assertThat(metadataLogs.getFirst().details())
				.contains("billing")
				.contains("tier")
				.contains("stripe_customer_id")
				.contains("internal_flag")
				.doesNotContain(PRIVATE_SECRET_VALUE);

		// User.toString() must redact private metadata
		User reloadedCarol = this.userService.getById(this.acmeRealm.id(), java.util.UUID.fromString(carolId));
		assertThat(reloadedCarol.toString()).contains("[REDACTED]").doesNotContain(PRIVATE_SECRET_VALUE);

		// Reject >5 nesting depth with 422
		this.mockMvc.perform(patch("/api/v1/realms/acme/users/" + carolId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"publicMetadata\":{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":\"too-deep\"}}}}}}}"))
				.andExpect(status().isUnprocessableContent());

		// Reject >16 KB payload with 422
		String huge = "{\"publicMetadata\":{\"blob\":\"" + "x".repeat(16_400) + "\"}}";
		this.mockMvc.perform(patch("/api/v1/realms/acme/users/" + carolId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content(huge))
				.andExpect(status().isUnprocessableContent());

		// Cross-realm isolation: acme admin API token cannot read/patch globex user metadata
		this.mockMvc.perform(get("/api/v1/realms/globex/users/" + this.globexUser.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(patch("/api/v1/realms/acme/users/" + this.globexUser.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"publicMetadata\":{\"hacked\":true}}"))
				.andExpect(status().isNotFound());
	}

	@Test
	void privateMetadataIsNotLeakedInUserInfoOrAccountPortalByDefault() throws Exception {
		this.userService.updateMetadata(
				this.acmeRealm.id(),
				this.alice.id(),
				"{\"tier\":\"pro\"}",
				"{\"stripe_customer_id\":\"" + PRIVATE_SECRET_VALUE + "\"}"
		);

		Map<String, String> tokens = executeAuthCodePkceFlow("acme", this.webClient, "alice", USER_PASSWORD, "openid profile email");
		String accessToken = tokens.get("access_token");
		String idToken = tokens.get("id_token");

		assertThat(idToken).isNotNull();
		SignedJWT parsedIdToken = SignedJWT.parse(idToken);
		assertThat(parsedIdToken.getJWTClaimsSet().getClaims().toString()).doesNotContain(PRIVATE_SECRET_VALUE);

		MvcResult userInfoResult = this.mockMvc.perform(get("/realms/acme/userinfo")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
				.andExpect(status().isOk())
				.andReturn();
		assertThat(userInfoResult.getResponse().getContentAsString()).doesNotContain(PRIVATE_SECRET_VALUE);

		// Account portal must never expose private_metadata
		Cookie userSession = loginUser("acme", "alice", USER_PASSWORD);
		this.mockMvc.perform(get("/realms/acme/account").cookie(userSession))
				.andExpect(status().isOk())
				.andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.content()
						.string(not(containsString(PRIVATE_SECRET_VALUE))));
	}

	@Test
	void declarativeClaimTemplatesMapIntoAccessIdUserInfoAndSkipUserRulesForM2m() throws Exception {
		this.userService.updateMetadata(
				this.acmeRealm.id(),
				this.alice.id(),
				"{\"billing\":{\"plan\":\"enterprise\"},\"locale_tag\":\"tr\"}",
				"{\"stripe\":{\"customer_id\":\"" + PRIVATE_SECRET_VALUE + "\"}}"
		);

		List<ClaimTemplateRule> rules = List.of(
				new ClaimTemplateRule("plan", ClaimTemplateSource.USER_PUBLIC_METADATA, "billing.plan", null, ClaimTemplateTarget.BOTH),
				new ClaimTemplateRule("missing_claim", ClaimTemplateSource.USER_PUBLIC_METADATA, "billing.does_not_exist", null, ClaimTemplateTarget.BOTH),
				new ClaimTemplateRule("stripe_id", ClaimTemplateSource.USER_PRIVATE_METADATA, "stripe.customer_id", null, ClaimTemplateTarget.ACCESS_TOKEN),
				new ClaimTemplateRule("app_roles", ClaimTemplateSource.USER_ROLES, null, null, ClaimTemplateTarget.ACCESS_TOKEN),
				new ClaimTemplateRule("app_groups", ClaimTemplateSource.USER_GROUPS, null, null, ClaimTemplateTarget.ID_TOKEN),
				new ClaimTemplateRule("tenant_type", ClaimTemplateSource.STATIC, null, "b2b", ClaimTemplateTarget.ACCESS_TOKEN),
				new ClaimTemplateRule("verified_partner", ClaimTemplateSource.STATIC, null, Boolean.TRUE, ClaimTemplateTarget.BOTH)
		);
		this.clientService.updateClaimTemplates(this.acmeRealm.id(), this.webClient.client().id(), rules);

		Map<String, String> tokens = executeAuthCodePkceFlow("acme", this.webClient, "alice", USER_PASSWORD, "openid profile email");
		JWTClaimsSet accessClaims = SignedJWT.parse(tokens.get("access_token")).getJWTClaimsSet();
		JWTClaimsSet idClaims = SignedJWT.parse(tokens.get("id_token")).getJWTClaimsSet();

		// Access token claims
		assertThat(accessClaims.getStringClaim("plan")).isEqualTo("enterprise");
		assertThat(accessClaims.getClaim("missing_claim")).isNull();
		assertThat(accessClaims.getStringClaim("stripe_id")).isEqualTo(PRIVATE_SECRET_VALUE);
		assertThat(accessClaims.getStringListClaim("app_roles")).contains("PRO_USER");
		assertThat(accessClaims.getClaim("app_groups")).isNull();
		assertThat(accessClaims.getStringClaim("tenant_type")).isEqualTo("b2b");
		assertThat(accessClaims.getBooleanClaim("verified_partner")).isTrue();

		// ID token claims (ACCESS_TOKEN-only private rule MUST NOT appear here)
		assertThat(idClaims.getStringClaim("plan")).isEqualTo("enterprise");
		assertThat(idClaims.getClaim("missing_claim")).isNull();
		assertThat(idClaims.getClaim("stripe_id")).isNull();
		assertThat(idClaims.getStringListClaim("app_groups")).contains("engineering");
		assertThat(idClaims.getClaim("tenant_type")).isNull();
		assertThat(idClaims.getBooleanClaim("verified_partner")).isTrue();

		// UserInfo includes ID_TOKEN/BOTH rules, never ACCESS_TOKEN-only private rule
		MvcResult userInfoResult = this.mockMvc.perform(get("/realms/acme/userinfo")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + tokens.get("access_token")))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.plan").value("enterprise"))
				.andExpect(jsonPath("$.app_groups[0]").value("engineering"))
				.andExpect(jsonPath("$.verified_partner").value(true))
				.andReturn();
		assertThat(userInfoResult.getResponse().getContentAsString())
				.doesNotContain(PRIVATE_SECRET_VALUE)
				.doesNotContain("stripe_id")
				.doesNotContain("missing_claim");

		// M2M client_credentials token skips user-sourced rules cleanly and applies STATIC rule
		this.clientService.updateClaimTemplates(this.acmeRealm.id(), this.m2mClient.client().id(), List.of(
				new ClaimTemplateRule("plan", ClaimTemplateSource.USER_PUBLIC_METADATA, "billing.plan", null, ClaimTemplateTarget.ACCESS_TOKEN),
				new ClaimTemplateRule("app_roles", ClaimTemplateSource.USER_ROLES, null, null, ClaimTemplateTarget.ACCESS_TOKEN),
				new ClaimTemplateRule("tenant_type", ClaimTemplateSource.STATIC, null, "m2m-b2b", ClaimTemplateTarget.ACCESS_TOKEN)
		));
		String m2mToken = obtainAdminApiToken("acme", this.m2mClient);
		JWTClaimsSet m2mClaims = SignedJWT.parse(m2mToken).getJWTClaimsSet();
		assertThat(m2mClaims.getStringClaim("tenant_type")).isEqualTo("m2m-b2b");
		assertThat(m2mClaims.getClaim("plan")).isNull();
		assertThat(m2mClaims.getClaim("app_roles")).isNull();
	}

	@Test
	void reservedClaimsRejectedAtSaveTimeAndSkippedAtRuntime() throws Exception {
		String apiToken = obtainAdminApiToken("acme", this.m2mClient);

		for (String reserved : List.of("sub", "iss", "aud", "exp", "sid", "scope", "jti", "events")) {
			String body = """
					{
					  "claimTemplates": [
					    {"claimName": "%s", "source": "STATIC", "staticValue": "tampered", "target": "BOTH"}
					  ]
					}
					""".formatted(reserved);
			this.mockMvc.perform(patch("/api/v1/realms/acme/clients/acme-web")
							.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken)
							.contentType(MediaType.APPLICATION_JSON)
							.content(body))
					.andExpect(status().isUnprocessableContent());
		}

		// Defense-in-depth: even if a reserved claim rule were injected directly into DB, runtime MUST ignore it
		this.jdbcClient.sql("""
				UPDATE oauth2_clients
				SET claim_templates = CAST(:json AS jsonb)
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("json", "[{\"claimName\":\"sub\",\"source\":\"STATIC\",\"staticValue\":\"evil-sub\",\"target\":\"BOTH\"},{\"claimName\":\"safe_claim\",\"source\":\"STATIC\",\"staticValue\":\"ok\",\"target\":\"BOTH\"}]")
				.param("realmId", this.acmeRealm.id())
				.param("id", this.webClient.client().id())
				.update();
		this.clientService.clearCache();

		Map<String, String> tokens = executeAuthCodePkceFlow("acme", this.webClient, "alice", USER_PASSWORD, "openid");
		JWTClaimsSet idClaims = SignedJWT.parse(tokens.get("id_token")).getJWTClaimsSet();
		assertThat(idClaims.getSubject()).isEqualTo(this.alice.id().toString()).isNotEqualTo("evil-sub");
		assertThat(idClaims.getStringClaim("safe_claim")).isEqualTo("ok");
	}

	@Test
	void adminUiMetadataAndClaimTemplatesWorkWithStrictCspAndExportImportRoundTrips() throws Exception {
		Cookie adminSession = loginUser("master", "admin", ADMIN_PASSWORD);

		// User metadata tab renders cleanly with strict CSP
		MvcResult metaTab = this.mockMvc.perform(get("/admin/realms/acme/users/" + this.alice.id() + "?tab=metadata")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andReturn();
		assertStrictCspMarkup(metaTab.getResponse().getContentAsString());

		// Invalid JSON returns 422 inline error
		this.mockMvc.perform(post("/admin/realms/acme/users/" + this.alice.id() + "/metadata")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("publicMetadata", "[1,2,3]")
						.param("privateMetadata", "{}"))
				.andExpect(status().isUnprocessableContent());

		// Valid HTMX save returns 200 and persists metadata
		MvcResult metaSave = this.mockMvc.perform(post("/admin/realms/acme/users/" + this.alice.id() + "/metadata")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("publicMetadata", "{\"plan\":\"starter\"}")
						.param("privateMetadata", "{\"internal_id\":\"int_42\"}"))
				.andExpect(status().isOk())
				.andReturn();
		assertStrictCspMarkup(metaSave.getResponse().getContentAsString());

		// Client claim templates tab renders cleanly and rejects reserved claim with 422
		MvcResult ctTab = this.mockMvc.perform(get("/admin/realms/acme/clients/" + this.webClient.client().id() + "?tab=claim-templates")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andReturn();
		assertStrictCspMarkup(ctTab.getResponse().getContentAsString());

		this.mockMvc.perform(post("/admin/realms/acme/clients/" + this.webClient.client().id() + "/claim-templates")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("claimName", "sub")
						.param("source", "STATIC")
						.param("staticValue", "evil")
						.param("target", "BOTH"))
				.andExpect(status().isUnprocessableContent());

		// Add valid rule via Admin UI
		MvcResult ctAdd = this.mockMvc.perform(post("/admin/realms/acme/clients/" + this.webClient.client().id() + "/claim-templates")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("claimName", "plan_tier")
						.param("source", "USER_PUBLIC_METADATA")
						.param("path", "plan")
						.param("target", "BOTH"))
				.andExpect(status().isOk())
				.andReturn();
		assertStrictCspMarkup(ctAdd.getResponse().getContentAsString());
		assertThat(ctAdd.getResponse().getContentAsString()).contains("plan_tier");

		// Realm Export/Import round-trip preserves claimTemplates
		String exportedJson = this.realmExportService.export(this.acmeRealm.id(), RealmExportFormat.JSON);
		assertThat(exportedJson).contains("\"claimTemplates\"").contains("plan_tier");

		String importedSlug = "acme-copy";
		String copyJson = exportedJson.replace("\"slug\" : \"acme\"", "\"slug\" : \"" + importedSlug + "\"");
		this.realmImportService.importConfig(copyJson, RealmExportFormat.JSON, RealmImportStrategy.CREATE_ONLY);

		Realm importedRealm = this.realmService.getByName(importedSlug);
		OAuth2Client importedClient = this.clientService.findByClientId(importedRealm.id(), "acme-web").orElseThrow();
		assertThat(importedClient.claimTemplates()).hasSize(1);
		assertThat(importedClient.claimTemplates().getFirst().claimName()).isEqualTo("plan_tier");
		assertThat(importedClient.claimTemplates().getFirst().source()).isEqualTo(ClaimTemplateSource.USER_PUBLIC_METADATA);
		assertThat(importedClient.claimTemplates().getFirst().path()).isEqualTo("plan");
		assertThat(importedClient.claimTemplates().getFirst().target()).isEqualTo(ClaimTemplateTarget.BOTH);

		// Remove rule via Admin UI
		this.mockMvc.perform(post("/admin/realms/acme/clients/" + this.webClient.client().id() + "/claim-templates/0/delete")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk());
		assertThat(this.clientService.getById(this.acmeRealm.id(), this.webClient.client().id()).claimTemplates()).isEmpty();
	}

	private Map<String, String> executeAuthCodePkceFlow(
			String realmName,
			OAuth2ClientWithSecret client,
			String username,
			String password,
			String scope
	) throws Exception {
		String codeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
		String codeChallenge = Base64.getUrlEncoder().withoutPadding()
				.encodeToString(MessageDigest.getInstance("SHA-256")
						.digest(codeVerifier.getBytes(StandardCharsets.US_ASCII)));

		Cookie authSession = loginUser(realmName, username, password);

		MvcResult authResult = this.mockMvc.perform(get("/realms/" + realmName + "/oauth2/authorize")
						.cookie(authSession)
						.queryParam("response_type", "code")
						.queryParam("client_id", client.client().clientId())
						.queryParam("redirect_uri", "https://app.acme.test/callback")
						.queryParam("scope", scope)
						.queryParam("state", "s123")
						.queryParam("code_challenge", codeChallenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String callbackUrl = authResult.getResponse().getRedirectedUrl();
		assertThat(callbackUrl)
				.as("Expected redirect to callback URL with code")
				.startsWith("https://app.acme.test/callback");
		String code = extractQueryParam(callbackUrl, "code");
		assertThat(code).isNotBlank();

		MvcResult tokenResult = this.mockMvc.perform(post("/realms/" + realmName + "/oauth2/token")
						.with(httpBasic(client.client().clientId(), client.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("code", code)
						.param("redirect_uri", "https://app.acme.test/callback")
						.param("code_verifier", codeVerifier))
				.andExpect(status().isOk())
				.andReturn();

		JsonNode json = JSON_MAPPER.readTree(tokenResult.getResponse().getContentAsString());
		return Map.of(
				"access_token", json.get("access_token").asString(),
				"id_token", json.has("id_token") ? json.get("id_token").asString() : ""
		);
	}

	private Cookie loginUser(String realm, String username, String password) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/" + realm + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie session = result.getResponse().getCookie("SESSION");
		assertThat(session).isNotNull();
		return session;
	}

	private String obtainAdminApiToken(String realm, OAuth2ClientWithSecret client) throws Exception {
		MvcResult tokenResult = this.mockMvc.perform(post("/realms/" + realm + "/oauth2/token")
						.with(httpBasic(client.client().clientId(), client.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ + " " + AdminApiScopes.WRITE))
				.andExpect(status().isOk())
				.andReturn();
		JsonNode body = JSON_MAPPER.readTree(tokenResult.getResponse().getContentAsString());
		return body.get("access_token").asString();
	}

	private static String extractQueryParam(String url, String name) {
		String query = URI.create(url).getRawQuery();
		if (query == null) {
			return null;
		}
		for (String part : query.split("&")) {
			String[] kv = part.split("=", 2);
			if (kv.length == 2 && name.equals(kv[0])) {
				return URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
			}
		}
		return null;
	}

	private static void assertStrictCspMarkup(String html) {
		assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find())
				.as("Expected zero inline <script> tags")
				.isFalse();
		assertThat(INLINE_EVENT_HANDLER_PATTERN.matcher(html).find())
				.as("Expected zero inline on*= event handlers")
				.isFalse();
	}

}
