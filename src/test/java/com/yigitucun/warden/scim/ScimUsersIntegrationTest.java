package com.yigitucun.warden.scim;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.oauth2.application.BackChannelLogoutService;
import com.yigitucun.warden.oauth2.domain.BackChannelLogoutDelivery;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.scim.application.ScimTokenCreated;
import com.yigitucun.warden.scim.application.ScimTokenService;
import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.webhook.application.WebhookService;
import com.yigitucun.warden.webhook.domain.WebhookDelivery;
import com.yigitucun.warden.webhook.infrastructure.WebhookDeliveryRepository;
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
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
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
		"warden.oidc.backchannel-logout.enabled=true",
		"warden.oidc.backchannel-logout.allow-insecure-targets=true",
		"warden.webhooks.enabled=true",
		"warden.webhooks.allow-insecure-targets=true"
})
class ScimUsersIntegrationTest extends AbstractIntegrationTest {

	private static final String SCIM_CONTENT_TYPE = ScimConstants.SCIM_MEDIA_TYPE_VALUE;
	private static final String TEST_PASSWORD = "Correct-Horse-Battery-Staple-2026!";
	private static final String REDIRECT_URI = "https://rp.scim.test/callback";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private OrganizationService organizationService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private ScimTokenService scimTokenService;

	@Autowired
	private UserSessionService userSessionService;

	@Autowired
	private TrustedDeviceService trustedDeviceService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private BackChannelLogoutService backChannelLogoutService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private WebhookService webhookService;

	@Autowired
	private WebhookDeliveryRepository webhookDeliveryRepository;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm realmA;
	private Realm realmB;
	private ScimTokenCreated realmAToken;
	private ScimTokenCreated realmBToken;

	@BeforeEach
	void setUp() {
		realmA = realmService.create("scim-acme", "SCIM Acme");
		realmB = realmService.create("scim-globex", "SCIM Globex");
		realmAToken = scimTokenService.createToken(realmA.id(), null, "Acme Okta SCIM", null, "test-setup");
		realmBToken = scimTokenService.createToken(realmB.id(), null, "Globex Entra SCIM", null, "test-setup");
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM oidc_backchannel_logout_deliveries").update();
		jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		jdbcClient.sql("DELETE FROM oauth2_refresh_token_history").update();
		jdbcClient.sql("DELETE FROM user_trusted_devices").update();
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM SPRING_SESSION").update();
		jdbcClient.sql("DELETE FROM webhook_deliveries").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
		jdbcClient.sql("DELETE FROM jwk_keys").update();
		jdbcClient.sql("DELETE FROM user_roles").update();
		jdbcClient.sql("DELETE FROM roles").update();
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				clientService.findAllByRealm(realm.id()).forEach(c -> clientService.delete(realm.id(), c.id()));
				userService.findAllByRealm(realm.id()).forEach(u -> {
					credentialService.deleteAllForUser(realm.id(), u.id());
					userService.delete(realm.id(), u.id());
				});
				realmService.delete(realm.id());
			}
		}
	}

	@Test
	void discoveryEndpointsReturnRfc7643CompliantScimJson() throws Exception {
		// ServiceProviderConfig (supports Accept: application/scim+json and Accept: application/json)
		mockMvc.perform(get("/realms/{realm}/scim/v2/ServiceProviderConfig", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.accept(SCIM_CONTENT_TYPE))
				.andExpect(status().isOk())
				.andExpect(content().contentTypeCompatibleWith(SCIM_CONTENT_TYPE))
				.andExpect(header().string(HttpHeaders.CONTENT_TYPE, containsString("application/scim+json")))
				.andExpect(jsonPath("$.schemas[0]").value(ScimConstants.SCHEMA_SERVICE_PROVIDER_CONFIG))
				.andExpect(jsonPath("$.patch.supported").value(true))
				.andExpect(jsonPath("$.filter.supported").value(true))
				.andExpect(jsonPath("$.filter.maxResults").value(200))
				.andExpect(jsonPath("$.bulk.supported").value(false))
				.andExpect(jsonPath("$.changePassword.supported").value(false))
				.andExpect(jsonPath("$.sort.supported").value(false))
				.andExpect(jsonPath("$.etag.supported").value(false))
				.andExpect(jsonPath("$.authenticationSchemes[0].type").value("oauthbearertoken"))
				.andExpect(jsonPath("$.meta.resourceType").value("ServiceProviderConfig"));

		// ResourceTypes list & single lookup
		mockMvc.perform(get("/realms/{realm}/scim/v2/ResourceTypes", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.accept(MediaType.APPLICATION_JSON))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.CONTENT_TYPE, containsString("application/scim+json")))
				.andExpect(jsonPath("$.schemas[0]").value(ScimConstants.SCHEMA_LIST_RESPONSE))
				.andExpect(jsonPath("$.totalResults").value(2))
				.andExpect(jsonPath("$.Resources[0].id").value("User"))
				.andExpect(jsonPath("$.Resources[0].endpoint").value("/Users"))
				.andExpect(jsonPath("$.Resources[0].schema").value(ScimConstants.SCHEMA_CORE_USER))
				.andExpect(jsonPath("$.Resources[1].id").value("Group"))
				.andExpect(jsonPath("$.Resources[1].endpoint").value("/Groups"))
				.andExpect(jsonPath("$.Resources[1].schema").value(ScimConstants.SCHEMA_CORE_GROUP));

		mockMvc.perform(get("/realms/{realm}/scim/v2/ResourceTypes/User", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.id").value("User"))
				.andExpect(jsonPath("$.meta.resourceType").value("ResourceType"));

		mockMvc.perform(get("/realms/{realm}/scim/v2/ResourceTypes/Unknown", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isNotFound())
				.andExpect(header().string(HttpHeaders.CONTENT_TYPE, containsString("application/scim+json")))
				.andExpect(jsonPath("$.schemas[0]").value(ScimConstants.SCHEMA_ERROR))
				.andExpect(jsonPath("$.status").value("404"));

		// Schemas list & single lookup (URN with colons and dots in path variable)
		mockMvc.perform(get("/realms/{realm}/scim/v2/Schemas", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.schemas[0]").value(ScimConstants.SCHEMA_LIST_RESPONSE))
				.andExpect(jsonPath("$.totalResults").value(2))
				.andExpect(jsonPath("$.Resources[0].id").value(ScimConstants.SCHEMA_CORE_USER))
				.andExpect(jsonPath("$.Resources[0].attributes[*].name", hasItem("userName")))
				.andExpect(jsonPath("$.Resources[0].attributes[*].name", hasItem("emails")))
				.andExpect(jsonPath("$.Resources[0].attributes[*].name", hasItem("active")))
				.andExpect(jsonPath("$.Resources[0].attributes[*].name", hasItem("groups")))
				.andExpect(jsonPath("$.Resources[1].id").value(ScimConstants.SCHEMA_CORE_GROUP))
				.andExpect(jsonPath("$.Resources[1].attributes[*].name", hasItem("displayName")))
				.andExpect(jsonPath("$.Resources[1].attributes[*].name", hasItem("members")));

		mockMvc.perform(get("/realms/{realm}/scim/v2/Schemas/{id}", realmA.name(), ScimConstants.SCHEMA_CORE_USER)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.id").value(ScimConstants.SCHEMA_CORE_USER))
				.andExpect(jsonPath("$.name").value("User"));
	}

	@Test
	void enforcesBearerAuthenticationRevocationExpiryAndStrictCrossRealmIsolation() throws Exception {
		// Missing token -> 401 SCIM Error
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users", realmA.name()))
				.andExpect(status().isUnauthorized())
				.andExpect(header().string(HttpHeaders.CONTENT_TYPE, containsString("application/scim+json")))
				.andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, containsString("Bearer")))
				.andExpect(jsonPath("$.schemas[0]").value(ScimConstants.SCHEMA_ERROR))
				.andExpect(jsonPath("$.status").value("401"));

		// Realm A token against Realm B -> 401 (strict tenant isolation)
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users", realmB.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isUnauthorized())
				.andExpect(header().string(HttpHeaders.CONTENT_TYPE, containsString("application/scim+json")))
				.andExpect(jsonPath("$.schemas[0]").value(ScimConstants.SCHEMA_ERROR))
				.andExpect(jsonPath("$.status").value("401"));

		mockMvc.perform(get("/realms/{realm}/scim/v2/ServiceProviderConfig", realmB.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.status").value("401"));

		// Revoked token -> 401
		ScimTokenCreated revocable = scimTokenService.createToken(realmA.id(), null, "Revocable", null, "test");
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(revocable.rawToken())))
				.andExpect(status().isOk());
		assertThat(scimTokenService.revokeToken(realmA.id(), revocable.token().id(), "test")).isTrue();
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(revocable.rawToken())))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.status").value("401"));

		// Expired token -> 401
		ScimTokenCreated expirable = scimTokenService.createToken(
				realmA.id(), null, "Expirable", Instant.now().plusSeconds(3600), "test");
		jdbcClient.sql("UPDATE scim_tokens SET expires_at = NOW() - INTERVAL '1 minute' WHERE id = :id")
				.param("id", expirable.token().id())
				.update();
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(expirable.rawToken())))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.status").value("401"));

		// Verify last_used_at was populated for valid token
		assertThat(scimTokenService.findById(realmA.id(), revocable.token().id()))
				.isPresent()
				.get()
				.extracting(t -> t.lastUsedAt())
				.isNotNull();
	}

	@Test
	void supportsFullUsersCrudFilteringPaginationUniquenessAndPatchStyles() throws Exception {
		// 1. POST /Users with application/scim+json (passwordless SSO-compatible user with email-shaped userName)
		MvcResult createAlice = mockMvc.perform(post("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "externalId": "okta-ext-alice",
								  "userName": "alice.scim@acme.test",
								  "name": {
								    "givenName": "Alice",
								    "familyName": "Smith"
								  },
								  "emails": [
								    { "value": "alice.scim@acme.test", "type": "work", "primary": true }
								  ],
								  "active": true
								}
								"""))
				.andExpect(status().isCreated())
				.andExpect(header().string(HttpHeaders.CONTENT_TYPE, containsString("application/scim+json")))
				.andExpect(header().string(HttpHeaders.LOCATION, containsString("/realms/scim-acme/scim/v2/Users/")))
				.andExpect(jsonPath("$.schemas[0]").value(ScimConstants.SCHEMA_CORE_USER))
				.andExpect(jsonPath("$.externalId").value("okta-ext-alice"))
				.andExpect(jsonPath("$.userName").value("alice.scim@acme.test"))
				.andExpect(jsonPath("$.name.givenName").value("Alice"))
				.andExpect(jsonPath("$.name.familyName").value("Smith"))
				.andExpect(jsonPath("$.name.formatted").value("Alice Smith"))
				.andExpect(jsonPath("$.displayName").value("Alice Smith"))
				.andExpect(jsonPath("$.emails[0].value").value("alice.scim@acme.test"))
				.andExpect(jsonPath("$.emails[0].type").value("work"))
				.andExpect(jsonPath("$.emails[0].primary").value(true))
				.andExpect(jsonPath("$.active").value(true))
				.andExpect(jsonPath("$.meta.resourceType").value("User"))
				.andExpect(jsonPath("$.password").doesNotExist())
				.andReturn();

		String aliceId = JSON_MAPPER.readTree(createAlice.getResponse().getContentAsString()).get("id").asString();
		assertThat(credentialService.hasPassword(realmA.id(), UUID.fromString(aliceId))).isFalse();

		// 2. POST /Users with application/json and omitted emails -> falls back to email-shaped userName
		MvcResult createBob = mockMvc.perform(post("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "externalId": "okta-ext-bob",
								  "userName": "bob.jones@acme.test",
								  "displayName": "Bob Jones"
								}
								"""))
				.andExpect(status().isCreated())
				.andExpect(header().string(HttpHeaders.CONTENT_TYPE, containsString("application/scim+json")))
				.andExpect(jsonPath("$.emails[0].value").value("bob.jones@acme.test"))
				.andExpect(jsonPath("$.name.givenName").value("Bob"))
				.andExpect(jsonPath("$.name.familyName").value("Jones"))
				.andExpect(jsonPath("$.active").value(true))
				.andReturn();
		String bobId = JSON_MAPPER.readTree(createBob.getResponse().getContentAsString()).get("id").asString();

		// 3. Duplicate userName / email / externalId -> 409 uniqueness
		mockMvc.perform(post("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "userName": "ALICE.SCIM@ACME.TEST"
								}
								"""))
				.andExpect(status().isConflict())
				.andExpect(jsonPath("$.schemas[0]").value(ScimConstants.SCHEMA_ERROR))
				.andExpect(jsonPath("$.status").value("409"))
				.andExpect(jsonPath("$.scimType").value("uniqueness"));

		mockMvc.perform(post("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "externalId": "okta-ext-alice",
								  "userName": "other.user@acme.test"
								}
								"""))
				.andExpect(status().isConflict())
				.andExpect(jsonPath("$.scimType").value("uniqueness"));

		// 4. GET /Users/{id}
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), aliceId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.id").value(aliceId))
				.andExpect(jsonPath("$.userName").value("alice.scim@acme.test"));

		// 5. GET /Users with filters & pagination
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.param("filter", "userName eq \"ALICE.SCIM@ACME.TEST\""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalResults").value(1))
				.andExpect(jsonPath("$.Resources[0].id").value(aliceId));

		mockMvc.perform(get("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.param("filter", "externalId eq \"okta-ext-bob\""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalResults").value(1))
				.andExpect(jsonPath("$.Resources[0].id").value(bobId));

		mockMvc.perform(get("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.param("filter", "emails[type eq \"work\"].value eq \"alice.scim@acme.test\" and active eq true"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalResults").value(1))
				.andExpect(jsonPath("$.Resources[0].id").value(aliceId));

		// Pagination: startIndex=1&count=1, then startIndex=2&count=1, then count=0
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.param("startIndex", "1")
						.param("count", "1"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalResults").value(2))
				.andExpect(jsonPath("$.startIndex").value(1))
				.andExpect(jsonPath("$.itemsPerPage").value(1))
				.andExpect(jsonPath("$.Resources", hasSize(1)));

		mockMvc.perform(get("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.param("startIndex", "2")
						.param("count", "1"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalResults").value(2))
				.andExpect(jsonPath("$.startIndex").value(2))
				.andExpect(jsonPath("$.itemsPerPage").value(1))
				.andExpect(jsonPath("$.Resources", hasSize(1)));

		mockMvc.perform(get("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.param("count", "0"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalResults").value(2))
				.andExpect(jsonPath("$.itemsPerPage").value(0))
				.andExpect(jsonPath("$.Resources", hasSize(0)));

		// Invalid filter -> 400 invalidFilter; quoted SQLi -> 200 with 0 results
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.param("filter", "userName eq \"a\" OR 1=1; DROP TABLE users;--"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.status").value("400"))
				.andExpect(jsonPath("$.scimType").value("invalidFilter"));

		mockMvc.perform(get("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.param("filter", "userName eq \"a'; DROP TABLE users;--\""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalResults").value(0));

		// 6. PUT /Users/{id}
		mockMvc.perform(put("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), aliceId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "externalId": "okta-ext-alice-v2",
								  "userName": "alice.scim@acme.test",
								  "name": {
								    "givenName": "Alicia",
								    "familyName": "Smithson"
								  },
								  "emails": [
								    { "value": "alicia@acme.test", "type": "work", "primary": true }
								  ],
								  "active": true
								}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.externalId").value("okta-ext-alice-v2"))
				.andExpect(jsonPath("$.name.givenName").value("Alicia"))
				.andExpect(jsonPath("$.name.familyName").value("Smithson"))
				.andExpect(jsonPath("$.emails[0].value").value("alicia@acme.test"));

		// 7. PATCH /Users/{id} — Okta path-less object style
		mockMvc.perform(patch("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), aliceId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [
								    {
								      "op": "replace",
								      "value": {
								        "name": { "givenName": "Ali" }
								      }
								    }
								  ]
								}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.name.givenName").value("Ali"))
				.andExpect(jsonPath("$.name.familyName").value("Smithson"));

		// 8. PATCH /Users/{id} — Entra explicit path + uppercase op + string boolean
		mockMvc.perform(patch("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), aliceId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [
								    { "op": "Replace", "path": "emails[type eq \\"work\\"].value", "value": "ali.new@acme.test" },
								    { "op": "Replace", "path": "active", "value": "False" }
								  ]
								}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.emails[0].value").value("ali.new@acme.test"))
				.andExpect(jsonPath("$.active").value(false));

		// Reactivate via PATCH
		mockMvc.perform(patch("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), aliceId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [
								    { "op": "Replace", "path": "active", "value": "True" }
								  ]
								}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.active").value(true));

		List<AuditLog> enabledAudits = auditLogService
				.findPageByRealm(realmA.id(), AuditAction.USER_ENABLED.name(), 0, 10)
				.items();
		assertThat(enabledAudits).anyMatch(log -> aliceId.equals(log.targetId()));

		// 9. DELETE /Users/{id} (realm-wide token) -> 204 & user gone
		mockMvc.perform(delete("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), bobId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isNoContent());

		mockMvc.perform(get("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), bobId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken())))
				.andExpect(status().isNotFound())
				.andExpect(jsonPath("$.status").value("404"));
	}

	@Test
	void deprovisioningKillSwitchRevokesSessionsOAuth2TokensTrustedDevicesEnqueuesBclAndEmitsAuditAndWebhook() throws Exception {
		// Configure webhook subscribed to USER_DISABLED
		webhookService.create(
				realmA.id(),
				"SCIM Deprovision Webhook",
				"http://127.0.0.1:19999/webhook",
				true,
				List.of(AuditAction.USER_DISABLED.name())
		);

		// Configure OIDC RP client with backchannel_logout_uri
		OAuth2ClientSettings rpSettings = new OAuth2ClientSettings(
				"SCIM BCL Relying Party",
				List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of(
						OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE,
						OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN
				),
				List.of(REDIRECT_URI),
				List.of(),
				List.of("openid", "profile", "email"),
				true,
				false,
				false,
				OAuth2Client.DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
				OAuth2Client.DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
				OAuth2ApplicationType.REGULAR_WEB,
				true,
				null,
				List.of(),
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				ClientLoginExperience.INDIVIDUALS,
				false,
				false,
				"http://127.0.0.1:19999/backchannel-logout",
				true
		);
		OAuth2ClientWithSecret rpClient = clientService.create(realmA.id(), "scim-bcl-rp", rpSettings);

		// Provision user via SCIM and set password so user can log in and obtain an OAuth2 authorization
		MvcResult createdResult = mockMvc.perform(post("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "externalId": "killswitch-001",
								  "userName": "victim@acme.test",
								  "name": { "givenName": "Vic", "familyName": "Tim" },
								  "active": true
								}
								"""))
				.andExpect(status().isCreated())
				.andReturn();
		UUID userId = UUID.fromString(
				JSON_MAPPER.readTree(createdResult.getResponse().getContentAsString()).get("id").asString());
		User user = userService.getById(realmA.id(), userId);
		credentialService.setPassword(realmA.id(), userId, TEST_PASSWORD);

		// Issue a trusted device for the user
		Realm updatedRealm = realmService.updateMfaSettings(
				realmA.id(),
				true,
				true,
				false,
				true,
				30,
				realmA.mfaPolicy()
		);
		MockHttpServletRequest tdReq = new MockHttpServletRequest();
		tdReq.setRemoteAddr("127.0.0.1");
		tdReq.addHeader("User-Agent", "Mozilla/5.0 Chrome/130.0");
		trustedDeviceService.issueTrustedDevice(updatedRealm, user, tdReq, new MockHttpServletResponse());
		assertThat(trustedDeviceService.listActiveDevices(realmA.id(), userId)).hasSize(1);

		// User logs in via browser form -> creates active UserSession + Spring Session
		MvcResult loginResult = mockMvc.perform(post("/realms/{realm}/login", realmA.name())
						.with(csrf())
						.param("username", "victim@acme.test")
						.param("password", TEST_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();
		Cookie sessionCookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		assertThat(userSessionService.findActiveByUser(realmA.id(), userId)).hasSize(1);

		// User completes OAuth2 Authorization Code + PKCE flow to acquire access & refresh tokens
		String codeVerifier = "scim-killswitch-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz";
		String codeChallenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
				MessageDigest.getInstance("SHA-256").digest(codeVerifier.getBytes(StandardCharsets.UTF_8)));

		MvcResult authResult = mockMvc.perform(get("/realms/{realm}/oauth2/authorize", realmA.name())
						.cookie(sessionCookie)
						.queryParam("response_type", "code")
						.queryParam("client_id", rpClient.client().clientId())
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid profile email")
						.queryParam("code_challenge", codeChallenge)
						.queryParam("code_challenge_method", "S256")
						.queryParam("state", "st-1"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String authRedirect = authResult.getResponse().getRedirectedUrl();
		assertThat(authRedirect).isNotNull();
		String authCode = UriComponentsBuilder.fromUri(URI.create(authRedirect))
				.build().getQueryParams().getFirst("code");
		assertThat(authCode).isNotBlank();

		MvcResult tokenResult = mockMvc.perform(post("/realms/{realm}/oauth2/token", realmA.name())
						.with(httpBasic(rpClient.client().clientId(), rpClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("code", authCode)
						.param("redirect_uri", REDIRECT_URI)
						.param("code_verifier", codeVerifier))
				.andExpect(status().isOk())
				.andReturn();
		JsonNode tokenJson = JSON_MAPPER.readTree(tokenResult.getResponse().getContentAsString());
		assertThat(tokenJson.get("access_token").asString()).isNotBlank();
		assertThat(tokenJson.get("refresh_token").asString()).isNotBlank();

		long authCountBefore = jdbcClient.sql(
				"SELECT COUNT(*) FROM oauth2_authorizations WHERE realm_id = :realmId AND principal_name = :principal")
				.param("realmId", realmA.id())
				.param("principal", "victim@acme.test")
				.query(Long.class)
				.single();
		assertThat(authCountBefore).isEqualTo(1L);

		// TRIGGER SCIM DEPROVISIONING KILL-SWITCH: PATCH active = false
		mockMvc.perform(patch("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), userId)
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [
								    { "op": "Replace", "path": "active", "value": false }
								  ]
								}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.active").value(false));

		// 1) User disabled in DB
		assertThat(userService.getById(realmA.id(), userId).enabled()).isFalse();

		// 2) Active sessions immediately revoked & browser cookie rejected
		assertThat(userSessionService.findActiveByUser(realmA.id(), userId)).isEmpty();
		mockMvc.perform(get("/realms/{realm}/account", realmA.name()).cookie(sessionCookie))
				.andExpect(status().is3xxRedirection());

		// 3) OAuth2 authorizations immediately revoked & refresh token cannot be used
		long authCountAfter = jdbcClient.sql(
				"SELECT COUNT(*) FROM oauth2_authorizations WHERE realm_id = :realmId AND principal_name = :principal")
				.param("realmId", realmA.id())
				.param("principal", "victim@acme.test")
				.query(Long.class)
				.single();
		assertThat(authCountAfter).isZero();

		mockMvc.perform(post("/realms/{realm}/oauth2/token", realmA.name())
						.with(httpBasic(rpClient.client().clientId(), rpClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "refresh_token")
						.param("refresh_token", tokenJson.get("refresh_token").asString()))
				.andExpect(status().isBadRequest());

		// 4) Back-Channel Logout delivery enqueued for the OIDC RP
		List<BackChannelLogoutDelivery> bclDeliveries = backChannelLogoutService.findRecentByRealm(realmA.id(), 20);
		assertThat(bclDeliveries).anyMatch(d ->
				rpClient.client().clientId().equals(d.clientId()) && userId.equals(d.userId()));

		// 5) Trusted devices revoked
		assertThat(trustedDeviceService.listActiveDevices(realmA.id(), userId)).isEmpty();

		// 6) Audit log & Webhook outbox event recorded
		List<AuditLog> disabledAudits = auditLogService
				.findPageByRealm(realmA.id(), AuditAction.USER_DISABLED.name(), 0, 10)
				.items();
		assertThat(disabledAudits).anyMatch(log ->
				userId.toString().equals(log.targetId())
						&& log.details() != null
						&& log.details().contains("source=scim"));

		List<WebhookDelivery> webhookDeliveries = webhookDeliveryRepository.findRecentByRealmId(realmA.id(), 20);
		assertThat(webhookDeliveries).anyMatch(d -> AuditAction.USER_DISABLED.name().equals(d.eventType()));
	}

	@Test
	void enforcesOrganizationScopedIsolationAndSafeMultiOrgDeleteSemantics() throws Exception {
		Organization orgA = organizationService.create(realmA.id(), "org-alpha", "Org Alpha");
		Organization orgB = organizationService.create(realmA.id(), "org-beta", "Org Beta");
		ScimTokenCreated orgAToken = scimTokenService.createToken(realmA.id(), orgA.id(), "Alpha SCIM", null, "admin");
		ScimTokenCreated orgBToken = scimTokenService.createToken(realmA.id(), orgB.id(), "Beta SCIM", null, "admin");

		// Org A creates user -> automatically linked to Org A
		MvcResult createAlphaUser = mockMvc.perform(post("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "userName": "alpha.user@alpha.test",
								  "name": { "givenName": "Alpha", "familyName": "One" }
								}
								"""))
				.andExpect(status().isCreated())
				.andReturn();
		UUID alphaUserId = UUID.fromString(
				JSON_MAPPER.readTree(createAlphaUser.getResponse().getContentAsString()).get("id").asString());
		assertThat(organizationService.isDirectMember(realmA.id(), orgA.id(), alphaUserId)).isTrue();
		assertThat(organizationService.isDirectMember(realmA.id(), orgB.id(), alphaUserId)).isFalse();

		// Org B creates user -> automatically linked to Org B
		MvcResult createBetaUser = mockMvc.perform(post("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(orgBToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "userName": "beta.user@beta.test",
								  "name": { "givenName": "Beta", "familyName": "Two" }
								}
								"""))
				.andExpect(status().isCreated())
				.andReturn();
		UUID betaUserId = UUID.fromString(
				JSON_MAPPER.readTree(createBetaUser.getResponse().getContentAsString()).get("id").asString());

		// Org A GET /Users ONLY lists Org A's member
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken())))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalResults").value(1))
				.andExpect(jsonPath("$.Resources[0].id").value(alphaUserId.toString()));

		// Org A CANNOT GET, PUT, PATCH, or DELETE Org B's user (all 404 — zero cross-org enumeration)
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), betaUserId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken())))
				.andExpect(status().isNotFound());

		mockMvc.perform(put("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), betaUserId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "userName": "hijacked@beta.test"
								}
								"""))
				.andExpect(status().isNotFound());

		mockMvc.perform(patch("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), betaUserId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [
								    { "op": "replace", "path": "active", "value": false }
								  ]
								}
								"""))
				.andExpect(status().isNotFound());

		mockMvc.perform(delete("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), betaUserId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken())))
				.andExpect(status().isNotFound());

		// Beta user remains completely untouched
		assertThat(userService.getById(realmA.id(), betaUserId).enabled()).isTrue();

		// Multi-org user safety: add alphaUser to Org B as well + record an active session & trusted device
		Realm mfaRealmA = realmService.updateMfaSettings(
				realmA.id(), true, true, false, true, 30, realmA.mfaPolicy());
		User alphaUser = userService.getById(realmA.id(), alphaUserId);
		User betaUser = userService.getById(realmA.id(), betaUserId);

		organizationService.addMember(realmA.id(), orgB.id(), alphaUserId);
		userSessionService.recordSession(realmA.id(), alphaUserId, "sess-multi-org-1", "127.0.0.1", "TestAgent");
		MockHttpServletRequest tdReq = new MockHttpServletRequest();
		tdReq.setRemoteAddr("127.0.0.1");
		tdReq.addHeader("User-Agent", "Mozilla/5.0 Chrome/130.0");
		trustedDeviceService.issueTrustedDevice(mfaRealmA, alphaUser, tdReq, new MockHttpServletResponse());
		assertThat(userSessionService.findActiveByUser(realmA.id(), alphaUserId)).hasSize(1);
		assertThat(trustedDeviceService.listActiveDevices(realmA.id(), alphaUserId)).hasSize(1);

		// Org A deletes alphaUser -> unlinks from Org A ONLY; MUST NOT wipe Org-B sessions/trusted devices or hard-delete
		mockMvc.perform(delete("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), alphaUserId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken())))
				.andExpect(status().isNoContent());

		assertThat(userSessionService.findActiveByUser(realmA.id(), alphaUserId)).hasSize(1);
		assertThat(trustedDeviceService.listActiveDevices(realmA.id(), alphaUserId)).hasSize(1);
		assertThat(organizationService.isDirectMember(realmA.id(), orgA.id(), alphaUserId)).isFalse();
		assertThat(organizationService.isDirectMember(realmA.id(), orgB.id(), alphaUserId)).isTrue();
		assertThat(userService.findById(realmA.id(), alphaUserId))
				.isPresent()
				.get()
				.extracting(User::enabled)
				.isEqualTo(true);

		// Org A no longer sees alphaUser, Org B still sees alphaUser
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), alphaUserId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken())))
				.andExpect(status().isNotFound());
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), alphaUserId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgBToken.rawToken())))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.active").value(true));

		// Single-org user delete: betaUser belongs ONLY to Org B -> Org B DELETE revokes sessions/devices & hard-deletes
		userSessionService.recordSession(realmA.id(), betaUserId, "sess-single-org-beta", "127.0.0.1", "TestAgent");
		trustedDeviceService.issueTrustedDevice(mfaRealmA, betaUser, tdReq, new MockHttpServletResponse());
		assertThat(userSessionService.findActiveByUser(realmA.id(), betaUserId)).hasSize(1);
		assertThat(trustedDeviceService.listActiveDevices(realmA.id(), betaUserId)).hasSize(1);

		mockMvc.perform(delete("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), betaUserId)
						.header(HttpHeaders.AUTHORIZATION, bearer(orgBToken.rawToken())))
				.andExpect(status().isNoContent());
		assertThat(userService.findById(realmA.id(), betaUserId)).isEmpty();
		assertThat(userSessionService.findActiveByUser(realmA.id(), betaUserId)).isEmpty();
		assertThat(trustedDeviceService.listActiveDevices(realmA.id(), betaUserId)).isEmpty();
	}

	@Test
	void orgScopedScimPreventsMultiOrgIdentityHijackCrossOrgLockoutAndUniquenessEnumeration() throws Exception {
		Organization orgA = organizationService.create(realmA.id(), "hard-org-a", "Hard Org A");
		Organization orgB = organizationService.create(realmA.id(), "hard-org-b", "Hard Org B");
		ScimTokenCreated orgAToken = scimTokenService.createToken(realmA.id(), orgA.id(), "Hard Org A SCIM", null, "admin");
		ScimTokenCreated orgBToken = scimTokenService.createToken(realmA.id(), orgB.id(), "Hard Org B SCIM", null, "admin");

		Realm mfaRealm = realmService.updateMfaSettings(
				realmA.id(), true, true, false, true, 30, realmA.mfaPolicy());

		// Provision shared multi-org user belonging to both Org A and Org B
		User sharedUser = userService.createScimUser(
				realmA.id(), "shared@corp.test", "shared@corp.test", "Shared", "User", "ext-shared-1", true);
		organizationService.addMember(realmA.id(), orgA.id(), sharedUser.id());
		organizationService.addMember(realmA.id(), orgB.id(), sharedUser.id());
		userSessionService.recordSession(realmA.id(), sharedUser.id(), "sess-shared-keep", "127.0.0.1", "OrgBBrowser");
		MockHttpServletRequest tdReq = new MockHttpServletRequest();
		tdReq.setRemoteAddr("127.0.0.1");
		tdReq.addHeader("User-Agent", "Mozilla/5.0 Chrome/130.0");
		trustedDeviceService.issueTrustedDevice(mfaRealm, sharedUser, tdReq, new MockHttpServletResponse());

		// 1. Org-A CANNOT mutate email or userName on multi-org user via PATCH or PUT (403 Forbidden)
		mockMvc.perform(patch("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), sharedUser.id())
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [
								    { "op": "replace", "path": "emails[type eq \\"work\\"].value", "value": "attacker@evil.test" }
								  ]
								}
								"""))
				.andExpect(status().isForbidden())
				.andExpect(jsonPath("$.status").value("403"));

		mockMvc.perform(patch("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), sharedUser.id())
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [
								    { "op": "replace", "path": "userName", "value": "attacker@evil.test" }
								  ]
								}
								"""))
				.andExpect(status().isForbidden())
				.andExpect(jsonPath("$.status").value("403"));

		mockMvc.perform(put("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), sharedUser.id())
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "userName": "hijacked@evil.test",
								  "emails": [{ "value": "hijacked@evil.test", "primary": true }],
								  "active": true
								}
								"""))
				.andExpect(status().isForbidden())
				.andExpect(jsonPath("$.status").value("403"));

		User unchanged = userService.getById(realmA.id(), sharedUser.id());
		assertThat(unchanged.username()).isEqualTo("shared@corp.test");
		assertThat(unchanged.email()).isEqualTo("shared@corp.test");

		// 2. Org-A CANNOT mutate email/userName of a user holding realm-level roles (403 Forbidden)
		Role realmRole = roleService.create(realmA.id(), "realm-operator", "Realm Operator");
		User privilegedUser = userService.createScimUser(
				realmA.id(), "realm.op@corp.test", "realm.op@corp.test", "Realm", "Op", null, true);
		organizationService.addMember(realmA.id(), orgA.id(), privilegedUser.id());
		roleService.assignRoleToUser(realmA.id(), privilegedUser.id(), realmRole.id());

		mockMvc.perform(patch("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), privilegedUser.id())
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [
								    { "op": "replace", "path": "emails[type eq \\"work\\"].value", "value": "takeover@evil.test" }
								  ]
								}
								"""))
				.andExpect(status().isForbidden());
		assertThat(userService.getById(realmA.id(), privilegedUser.id()).email()).isEqualTo("realm.op@corp.test");

		// 3. Org-A PATCH active=false on multi-org user unlinks from Org-A instead of globally disabling or wiping sessions
		mockMvc.perform(patch("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), sharedUser.id())
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
								  "Operations": [
								    { "op": "replace", "path": "active", "value": false }
								  ]
								}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.active").value(false));

		assertThat(organizationService.isDirectMember(realmA.id(), orgA.id(), sharedUser.id())).isFalse();
		assertThat(organizationService.isDirectMember(realmA.id(), orgB.id(), sharedUser.id())).isTrue();
		assertThat(userService.getById(realmA.id(), sharedUser.id()).enabled()).isTrue();
		assertThat(userSessionService.findActiveByUser(realmA.id(), sharedUser.id())).hasSize(1);
		assertThat(trustedDeviceService.listActiveDevices(realmA.id(), sharedUser.id())).hasSize(1);

		// Re-link to Org-A and verify PUT active=false follows identical safe unlink semantics
		organizationService.addMember(realmA.id(), orgA.id(), sharedUser.id());
		mockMvc.perform(put("/realms/{realm}/scim/v2/Users/{id}", realmA.name(), sharedUser.id())
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "userName": "shared@corp.test",
								  "emails": [{ "value": "shared@corp.test", "primary": true }],
								  "active": false
								}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.active").value(false));

		assertThat(organizationService.isDirectMember(realmA.id(), orgA.id(), sharedUser.id())).isFalse();
		assertThat(userService.getById(realmA.id(), sharedUser.id()).enabled()).isTrue();
		assertThat(userSessionService.findActiveByUser(realmA.id(), sharedUser.id())).hasSize(1);
		assertThat(trustedDeviceService.listActiveDevices(realmA.id(), sharedUser.id())).hasSize(1);

		// 4. P2-5: Org-scoped uniqueness conflicts return generic 409 detail without leaking field or value
		mockMvc.perform(post("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(orgBToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "externalId": "secret-orgb-ext-id",
								  "userName": "secret.orgb@beta.test",
								  "emails": [{ "value": "secret.orgb.mail@beta.test", "primary": true }]
								}
								"""))
				.andExpect(status().isCreated());

		MvcResult usernameCollision = mockMvc.perform(post("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "userName": "secret.orgb@beta.test"
								}
								"""))
				.andExpect(status().isConflict())
				.andExpect(jsonPath("$.scimType").value("uniqueness"))
				.andReturn();
		String detail1 = JSON_MAPPER.readTree(usernameCollision.getResponse().getContentAsString()).get("detail").asString();

		MvcResult externalIdCollision = mockMvc.perform(post("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(orgAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "externalId": "secret-orgb-ext-id",
								  "userName": "distinct.user@alpha.test"
								}
								"""))
				.andExpect(status().isConflict())
				.andExpect(jsonPath("$.scimType").value("uniqueness"))
				.andReturn();
		String detail2 = JSON_MAPPER.readTree(externalIdCollision.getResponse().getContentAsString()).get("detail").asString();

		assertThat(detail1).isEqualTo(detail2);
		assertThat(detail1)
				.doesNotContainIgnoringCase("userName")
				.doesNotContainIgnoringCase("email")
				.doesNotContainIgnoringCase("externalId")
				.doesNotContain("secret.orgb")
				.doesNotContain("secret-orgb-ext-id");
	}

	@Test
	void scimChainIsStrictlyStatelessNonCookieAndAcceptsBearerMutationsWithoutCsrf() throws Exception {
		User alice = userService.create(realmA.id(), "scim-cookie-alice", "scim-cookie-alice@acme.test", "Alice", "Cookie");
		credentialService.setPassword(realmA.id(), alice.id(), TEST_PASSWORD);

		MvcResult loginResult = mockMvc.perform(post("/realms/{realm}/login", realmA.name())
						.with(csrf())
						.param("username", "scim-cookie-alice")
						.param("password", TEST_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();
		Cookie browserSession = loginResult.getResponse().getCookie("SESSION");
		assertThat(browserSession).isNotNull();

		// Browser SESSION cookie alone MUST NEVER authenticate to SCIM (non-cookie chain)
		mockMvc.perform(get("/realms/{realm}/scim/v2/Users", realmA.name())
						.cookie(browserSession))
				.andExpect(status().isUnauthorized());
		mockMvc.perform(post("/realms/{realm}/scim/v2/Users", realmA.name())
						.cookie(browserSession)
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "userName": "csrf-attempt@acme.test"
								}
								"""))
				.andExpect(status().isUnauthorized());

		// Bearer-authenticated SCIM POST works without CSRF token and creates NO session or cookie
		MvcResult created = mockMvc.perform(post("/realms/{realm}/scim/v2/Users", realmA.name())
						.header(HttpHeaders.AUTHORIZATION, bearer(realmAToken.rawToken()))
						.contentType(SCIM_CONTENT_TYPE)
						.content("""
								{
								  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
								  "userName": "stateless.scim@acme.test",
								  "emails": [{ "value": "stateless.scim@acme.test", "primary": true }]
								}
								"""))
				.andExpect(status().isCreated())
				.andReturn();
		assertThat(created.getRequest().getSession(false)).isNull();
		assertThat(created.getResponse().getHeader(HttpHeaders.SET_COOKIE)).isNull();
	}

	private static String bearer(String rawToken) {
		return "Bearer " + rawToken;
	}

}
