package com.yigitucun.warden.api;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.scim.application.ScimTokenCreated;
import com.yigitucun.warden.scim.application.ScimTokenService;
import com.yigitucun.warden.scim.domain.ScimConstants;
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
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
@TestPropertySource(properties = {
		"springdoc.api-docs.enabled=true",
		"springdoc.swagger-ui.enabled=true"
})
class ScimTokenAdminApiIntegrationTest extends AbstractIntegrationTest {

	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
	};

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private OrganizationService organizationService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private JwkKeyService jwkKeyService;

	@Autowired
	private ScimTokenService scimTokenService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private Organization acmeOrg;
	private Organization globexOrg;
	private OAuth2ClientWithSecret masterAdminClient;
	private OAuth2ClientWithSecret acmeAdminClient;

	@BeforeEach
	void setUp() {
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		this.globexRealm = this.realmService.create("globex", "Globex Inc");
		this.acmeOrg = this.organizationService.create(this.acmeRealm.id(), "northwind", "Northwind Labs");
		this.globexOrg = this.organizationService.create(this.globexRealm.id(), "initech", "Initech LLC");

		this.masterAdminClient = createServiceClient(
				this.masterRealm.id(),
				"master-api-scim",
				List.of(AdminApiScopes.READ, AdminApiScopes.WRITE)
		);
		this.acmeAdminClient = createServiceClient(
				this.acmeRealm.id(),
				"acme-api-scim",
				List.of(AdminApiScopes.READ, AdminApiScopes.WRITE)
		);
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM scim_tokens").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
		this.jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		this.jdbcClient.sql("DELETE FROM jwk_keys").update();
		this.jwkKeyService.clearCache();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.clientService.findAllByRealm(realm.id())
						.forEach(client -> this.clientService.delete(realm.id(), client.id()));
				this.realmService.delete(realm.id());
			}
			else {
				this.clientService.findAllByRealm(realm.id()).stream()
						.filter(client -> "master-api-scim".equals(client.clientId()))
						.forEach(client -> this.clientService.delete(realm.id(), client.id()));
			}
		}
	}

	@Test
	void createListGetAndRevokeRealmWideAndOrgScopedTokensWithImmediateScimEnforcement() throws Exception {
		String rwToken = obtainClientCredentialsToken(
				"acme",
				this.acmeAdminClient.client().clientId(),
				this.acmeAdminClient.rawClientSecret(),
				AdminApiScopes.READ + " " + AdminApiScopes.WRITE
		);

		// 1. Create realm-wide SCIM token with expiresInDays
		MvcResult realmCreate = this.mockMvc.perform(post("/api/v1/realms/acme/scim/tokens")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "name": "Okta Production",
								  "expiresInDays": 90
								}
								"""))
				.andExpect(status().isCreated())
				.andExpect(header().string(HttpHeaders.LOCATION, startsWith("/api/v1/realms/acme/scim/tokens/")))
				.andExpect(jsonPath("$.name").value("Okta Production"))
				.andExpect(jsonPath("$.organizationId").doesNotExist())
				.andExpect(jsonPath("$.organizationName").doesNotExist())
				.andExpect(jsonPath("$.tokenPrefix", startsWith(ScimConstants.TOKEN_PREFIX)))
				.andExpect(jsonPath("$.status").value("ACTIVE"))
				.andExpect(jsonPath("$.enabled").value(true))
				.andExpect(jsonPath("$.token", startsWith(ScimConstants.TOKEN_PREFIX)))
				.andExpect(jsonPath("$.tokenHash").doesNotExist())
				.andExpect(jsonPath("$.expiresAt").isNotEmpty())
				.andExpect(jsonPath("$.createdBy").value("client:acme:acme-api-scim"))
				.andExpect(jsonPath("$.createdAt").isNotEmpty())
				.andReturn();

		Map<String, Object> realmBody = parseJson(realmCreate.getResponse().getContentAsString());
		String realmTokenId = (String) realmBody.get("id");
		String realmRawToken = (String) realmBody.get("token");
		assertThat(realmTokenId).isNotBlank();
		assertThat(realmRawToken).startsWith(ScimConstants.TOKEN_PREFIX);

		// Newly created token works immediately against /realms/acme/scim/v2/Users
		this.mockMvc.perform(get("/realms/acme/scim/v2/Users")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + realmRawToken))
				.andExpect(status().isOk())
				.andExpect(content().contentTypeCompatibleWith(ScimConstants.SCIM_MEDIA_TYPE_VALUE))
				.andExpect(jsonPath("$.totalResults").value(0));

		// 2. Create organization-scoped SCIM token with explicit expiresAt
		Instant futureExpiry = Instant.now().plus(30, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);
		MvcResult orgCreate = this.mockMvc.perform(post("/api/v1/realms/acme/scim/tokens")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "name": "Entra Northwind",
								  "organizationId": "%s",
								  "expiresAt": "%s"
								}
								""".formatted(this.acmeOrg.id(), futureExpiry)))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.name").value("Entra Northwind"))
				.andExpect(jsonPath("$.organizationId").value(this.acmeOrg.id().toString()))
				.andExpect(jsonPath("$.organizationName").value("Northwind Labs"))
				.andExpect(jsonPath("$.status").value("ACTIVE"))
				.andExpect(jsonPath("$.token", startsWith(ScimConstants.TOKEN_PREFIX)))
				.andExpect(jsonPath("$.tokenHash").doesNotExist())
				.andReturn();

		Map<String, Object> orgBody = parseJson(orgCreate.getResponse().getContentAsString());
		String orgTokenId = (String) orgBody.get("id");
		String orgRawToken = (String) orgBody.get("token");

		// 3. List all tokens: returns metadata only, NEVER leaks raw tokens or tokenHash
		this.mockMvc.perform(get("/api/v1/realms/acme/scim/tokens")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$", hasSize(2)))
				.andExpect(jsonPath("$[0].token").doesNotExist())
				.andExpect(jsonPath("$[0].tokenHash").doesNotExist())
				.andExpect(jsonPath("$[1].token").doesNotExist())
				.andExpect(jsonPath("$[1].tokenHash").doesNotExist())
				.andExpect(content().string(not(containsString(realmRawToken))))
				.andExpect(content().string(not(containsString(orgRawToken))))
				.andExpect(content().string(not(containsString("tokenHash"))));

		// 4. Filter by organizationId: returns only org-scoped token
		this.mockMvc.perform(get("/api/v1/realms/acme/scim/tokens")
						.param("organizationId", this.acmeOrg.id().toString())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$", hasSize(1)))
				.andExpect(jsonPath("$[0].id").value(orgTokenId))
				.andExpect(jsonPath("$[0].organizationId").value(this.acmeOrg.id().toString()))
				.andExpect(jsonPath("$[0].organizationName").value("Northwind Labs"))
				.andExpect(jsonPath("$[0].token").doesNotExist());

		// 5. Get single token by ID (no raw token or hash)
		this.mockMvc.perform(get("/api/v1/realms/acme/scim/tokens/" + realmTokenId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.id").value(realmTokenId))
				.andExpect(jsonPath("$.status").value("ACTIVE"))
				.andExpect(jsonPath("$.lastUsedAt").isNotEmpty())
				.andExpect(jsonPath("$.token").doesNotExist())
				.andExpect(jsonPath("$.tokenHash").doesNotExist());

		// 6. Revoke token (DELETE -> 204) + idempotent repeat (DELETE -> 204)
		this.mockMvc.perform(delete("/api/v1/realms/acme/scim/tokens/" + realmTokenId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isNoContent());

		this.mockMvc.perform(delete("/api/v1/realms/acme/scim/tokens/" + realmTokenId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isNoContent());

		// Status updated to REVOKED
		this.mockMvc.perform(get("/api/v1/realms/acme/scim/tokens/" + realmTokenId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("REVOKED"))
				.andExpect(jsonPath("$.enabled").value(false))
				.andExpect(jsonPath("$.revokedAt").isNotEmpty());

		// Revoked token is immediately rejected with 401 on /realms/acme/scim/v2/Users
		this.mockMvc.perform(get("/realms/acme/scim/v2/Users")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + realmRawToken))
				.andExpect(status().isUnauthorized())
				.andExpect(content().contentTypeCompatibleWith(ScimConstants.SCIM_MEDIA_TYPE_VALUE));

		// Org-scoped token remains active
		this.mockMvc.perform(get("/realms/acme/scim/v2/Users")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + orgRawToken))
				.andExpect(status().isOk());

		// Verify audit events recorded
		List<String> actions = this.jdbcClient.sql("SELECT action FROM audit_logs WHERE realm_id = :realmId")
				.param("realmId", this.acmeRealm.id())
				.query(String.class)
				.list();
		assertThat(actions).contains(
				AuditAction.SCIM_TOKEN_CREATED.name(),
				AuditAction.SCIM_TOKEN_REVOKED.name()
		);
	}

	@Test
	void validatesRequestPayloadAndRejectsCrossRealmOrganizationIds() throws Exception {
		String rwToken = obtainClientCredentialsToken(
				"acme",
				this.acmeAdminClient.client().clientId(),
				this.acmeAdminClient.rawClientSecret(),
				AdminApiScopes.READ + " " + AdminApiScopes.WRITE
		);

		// Blank name -> 400
		this.mockMvc.perform(post("/api/v1/realms/acme/scim/tokens")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"name": "   "}
								"""))
				.andExpect(status().isBadRequest())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		// Both expiresAt and expiresInDays -> 400
		this.mockMvc.perform(post("/api/v1/realms/acme/scim/tokens")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "name": "Bad Expiry",
								  "expiresInDays": 30,
								  "expiresAt": "%s"
								}
								""".formatted(Instant.now().plus(30, ChronoUnit.DAYS))))
				.andExpect(status().isBadRequest())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		// Past expiresAt -> 400
		this.mockMvc.perform(post("/api/v1/realms/acme/scim/tokens")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "name": "Expired Token",
								  "expiresAt": "%s"
								}
								""".formatted(Instant.now().minus(1, ChronoUnit.DAYS))))
				.andExpect(status().isBadRequest());

		// Out-of-range expiresInDays -> 400
		this.mockMvc.perform(post("/api/v1/realms/acme/scim/tokens")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"name": "Zero Days", "expiresInDays": 0}
								"""))
				.andExpect(status().isBadRequest());

		// Cross-realm organizationId on create -> 404
		this.mockMvc.perform(post("/api/v1/realms/acme/scim/tokens")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "name": "Cross Realm Org",
								  "organizationId": "%s"
								}
								""".formatted(this.globexOrg.id())))
				.andExpect(status().isNotFound())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		// Cross-realm organizationId filter on list -> 404
		this.mockMvc.perform(get("/api/v1/realms/acme/scim/tokens")
						.param("organizationId", this.globexOrg.id().toString())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isNotFound());
	}

	@Test
	void enforcesCrossRealmIsolationAndAdminApiScopes() throws Exception {
		String masterRwToken = obtainClientCredentialsToken(
				"master",
				this.masterAdminClient.client().clientId(),
				this.masterAdminClient.rawClientSecret(),
				AdminApiScopes.READ + " " + AdminApiScopes.WRITE
		);
		String acmeReadOnlyToken = obtainClientCredentialsToken(
				"acme",
				this.acmeAdminClient.client().clientId(),
				this.acmeAdminClient.rawClientSecret(),
				AdminApiScopes.READ
		);
		String acmeWriteOnlyToken = obtainClientCredentialsToken(
				"acme",
				this.acmeAdminClient.client().clientId(),
				this.acmeAdminClient.rawClientSecret(),
				AdminApiScopes.WRITE
		);

		ScimTokenCreated globexToken = this.scimTokenService.createToken(
				this.globexRealm.id(), null, "Globex SCIM", null, "test");

		// Unauthenticated -> 401
		this.mockMvc.perform(get("/api/v1/realms/acme/scim/tokens"))
				.andExpect(status().isUnauthorized());

		// Read-only scope can list but cannot create or revoke -> 403
		this.mockMvc.perform(get("/api/v1/realms/acme/scim/tokens")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeReadOnlyToken))
				.andExpect(status().isOk());
		this.mockMvc.perform(post("/api/v1/realms/acme/scim/tokens")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeReadOnlyToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"name": "Denied"}
								"""))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(delete("/api/v1/realms/acme/scim/tokens/" + UUID.randomUUID())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeReadOnlyToken))
				.andExpect(status().isForbidden());

		// Write-only scope cannot list -> 403
		this.mockMvc.perform(get("/api/v1/realms/acme/scim/tokens")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeWriteOnlyToken))
				.andExpect(status().isForbidden());

		// Acme token cannot access Globex endpoints -> 403
		this.mockMvc.perform(get("/api/v1/realms/globex/scim/tokens")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeReadOnlyToken))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(delete("/api/v1/realms/globex/scim/tokens/" + globexToken.token().id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeWriteOnlyToken))
				.andExpect(status().isForbidden());

		// Even with a master token, a Globex token ID under Acme path returns 404 and does NOT revoke Globex token
		this.mockMvc.perform(get("/api/v1/realms/acme/scim/tokens/" + globexToken.token().id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterRwToken))
				.andExpect(status().isNotFound());
		this.mockMvc.perform(delete("/api/v1/realms/acme/scim/tokens/" + globexToken.token().id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterRwToken))
				.andExpect(status().isNotFound());

		// Globex SCIM token must still be valid on Globex SCIM API
		this.mockMvc.perform(get("/realms/globex/scim/v2/Users")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + globexToken.rawToken()))
				.andExpect(status().isOk());
	}

	@Test
	void permanentDeleteEnforcesTwoStepGuardAuditsAndIsolatesCrossRealmTokens() throws Exception {
		String acmeRwToken = obtainClientCredentialsToken(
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
		String masterRwToken = obtainClientCredentialsToken(
				"master",
				this.masterAdminClient.client().clientId(),
				this.masterAdminClient.rawClientSecret(),
				AdminApiScopes.READ + " " + AdminApiScopes.WRITE
		);

		ScimTokenCreated realmToken = this.scimTokenService.createToken(
				this.acmeRealm.id(), null, "Okta Cleanup Test", null, "test");
		UUID realmTokenId = realmToken.token().id();

		// 1. Permanent delete of an ACTIVE token is rejected with 409 Conflict ProblemDetail
		this.mockMvc.perform(delete("/api/v1/realms/acme/scim/tokens/" + realmTokenId)
						.param("permanent", "true")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeRwToken))
				.andExpect(status().isConflict())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
				.andExpect(jsonPath("$.status").value(409))
				.andExpect(jsonPath("$.title").value("Conflict"));

		// Token remains persisted and active on SCIM API
		assertThat(this.scimTokenService.findById(this.acmeRealm.id(), realmTokenId)).isPresent();
		this.mockMvc.perform(get("/realms/acme/scim/v2/Users")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + realmToken.rawToken()))
				.andExpect(status().isOk());

		// 2. Step 1: Revoke (permanent=false default) -> 204
		this.mockMvc.perform(delete("/api/v1/realms/acme/scim/tokens/" + realmTokenId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeRwToken))
				.andExpect(status().isNoContent());

		// 3. Step 2: Permanent delete of REVOKED token -> 204, row removed, SCIM_TOKEN_DELETED audited
		this.mockMvc.perform(delete("/api/v1/realms/acme/scim/tokens/" + realmTokenId)
						.param("permanent", "true")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeRwToken))
				.andExpect(status().isNoContent());

		assertThat(this.scimTokenService.findById(this.acmeRealm.id(), realmTokenId)).isEmpty();
		Integer remainingRows = this.jdbcClient.sql("SELECT COUNT(*) FROM scim_tokens WHERE id = :id")
				.param("id", realmTokenId)
				.query(Integer.class)
				.single();
		assertThat(remainingRows).isZero();

		this.mockMvc.perform(get("/api/v1/realms/acme/scim/tokens/" + realmTokenId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeRwToken))
				.andExpect(status().isNotFound());

		Map<String, Object> deletedAudit = this.jdbcClient.sql("""
				SELECT actor_username, target_type, target_id, details
				FROM audit_logs
				WHERE realm_id = :realmId
				  AND action = :action
				  AND target_id = :targetId
				""")
				.param("realmId", this.acmeRealm.id())
				.param("action", AuditAction.SCIM_TOKEN_DELETED.name())
				.param("targetId", realmTokenId.toString())
				.query()
				.singleRow();
		assertThat(deletedAudit.get("actor_username")).isEqualTo("client:acme:acme-api-scim");
		assertThat(deletedAudit.get("target_type")).isEqualTo("SCIM_TOKEN");
		assertThat((String) deletedAudit.get("details"))
				.contains("tokenId=" + realmTokenId)
				.contains("name=Okta Cleanup Test")
				.contains("tokenPrefix=" + realmToken.token().tokenPrefix())
				.contains("scope=realm")
				.doesNotContain(realmToken.rawToken())
				.doesNotContain(realmToken.token().tokenHash());

		// 4. EXPIRED (non-revoked) org-scoped token can also be permanently deleted directly
		ScimTokenCreated expiredOrgToken = this.scimTokenService.createToken(
				this.acmeRealm.id(),
				this.acmeOrg.id(),
				"Expired Entra Org Token",
				Instant.now().plus(1, ChronoUnit.DAYS),
				"test"
		);
		UUID expiredTokenId = expiredOrgToken.token().id();
		this.jdbcClient.sql("UPDATE scim_tokens SET expires_at = NOW() - INTERVAL '1 hour' WHERE id = :id")
				.param("id", expiredTokenId)
				.update();

		this.mockMvc.perform(get("/api/v1/realms/acme/scim/tokens/" + expiredTokenId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeRwToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("EXPIRED"));

		this.mockMvc.perform(delete("/api/v1/realms/acme/scim/tokens/" + expiredTokenId)
						.param("permanent", "true")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeRwToken))
				.andExpect(status().isNoContent());

		assertThat(this.scimTokenService.findById(this.acmeRealm.id(), expiredTokenId)).isEmpty();
		String expiredAuditDetails = this.jdbcClient.sql("""
				SELECT details
				FROM audit_logs
				WHERE realm_id = :realmId
				  AND action = :action
				  AND target_id = :targetId
				""")
				.param("realmId", this.acmeRealm.id())
				.param("action", AuditAction.SCIM_TOKEN_DELETED.name())
				.param("targetId", expiredTokenId.toString())
				.query(String.class)
				.single();
		assertThat(expiredAuditDetails)
				.contains("organizationId=" + this.acmeOrg.id())
				.contains("status=EXPIRED");

		// 5. Cross-realm permanent delete returns 404 and leaves other realm's revoked token intact; read-only gets 403
		ScimTokenCreated globexToken = this.scimTokenService.createToken(
				this.globexRealm.id(), null, "Globex Revoked Token", null, "test");
		this.scimTokenService.revokeToken(this.globexRealm.id(), globexToken.token().id(), "test");

		this.mockMvc.perform(delete("/api/v1/realms/acme/scim/tokens/" + globexToken.token().id())
						.param("permanent", "true")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterRwToken))
				.andExpect(status().isNotFound());
		assertThat(this.scimTokenService.findById(this.globexRealm.id(), globexToken.token().id())).isPresent();

		this.mockMvc.perform(delete("/api/v1/realms/acme/scim/tokens/" + UUID.randomUUID())
						.param("permanent", "true")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeReadOnlyToken))
				.andExpect(status().isForbidden());
	}

	@Test
	@SuppressWarnings("unchecked")
	void openApiSpecIncludesScimTokenEndpoints() throws Exception {
		MvcResult apiDocsResult = this.mockMvc.perform(get("/v3/api-docs"))
				.andExpect(status().isOk())
				.andReturn();

		Map<String, Object> spec = parseJson(apiDocsResult.getResponse().getContentAsString());
		Map<String, Object> paths = (Map<String, Object>) spec.get("paths");
		Set<String> pathKeys = paths.keySet();

		assertThat(pathKeys).contains(
				"/api/v1/realms/{realm}/scim/tokens",
				"/api/v1/realms/{realm}/scim/tokens/{tokenId}"
		);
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
