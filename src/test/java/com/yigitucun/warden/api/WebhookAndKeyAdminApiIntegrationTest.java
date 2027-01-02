package com.yigitucun.warden.api;

import java.sql.Timestamp;
import java.time.Instant;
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
import com.yigitucun.warden.jwk.domain.JwkKey;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.webhook.application.WebhookService;
import com.yigitucun.warden.webhook.application.WebhookWithSecret;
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
class WebhookAndKeyAdminApiIntegrationTest extends AbstractIntegrationTest {

	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
	};

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private WebhookService webhookService;

	@Autowired
	private JwkKeyService jwkKeyService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private OAuth2ClientWithSecret acmeAdminClient;
	private OAuth2ClientWithSecret masterAdminClient;

	@BeforeEach
	void setUp() {
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		this.globexRealm = this.realmService.create("globex", "Globex Inc");

		this.masterAdminClient = createServiceClient(
				this.masterRealm.id(),
				"master-api-wk",
				List.of(AdminApiScopes.READ, AdminApiScopes.WRITE)
		);
		this.acmeAdminClient = createServiceClient(
				this.acmeRealm.id(),
				"acme-api-wk",
				List.of(AdminApiScopes.READ, AdminApiScopes.WRITE)
		);
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
		this.jdbcClient.sql("DELETE FROM webhook_deliveries").update();
		this.jdbcClient.sql("DELETE FROM realm_webhooks").update();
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
						.filter(client -> "master-api-wk".equals(client.clientId()))
						.forEach(client -> this.clientService.delete(realm.id(), client.id()));
			}
		}
	}

	@Test
	void webhookCrudSecretRotationDeliveriesRetryAndSsrfProtection() throws Exception {
		String rwToken = obtainClientCredentialsToken(
				"acme",
				this.acmeAdminClient.client().clientId(),
				this.acmeAdminClient.rawClientSecret(),
				AdminApiScopes.READ + " " + AdminApiScopes.WRITE
		);
		String readOnlyToken = obtainClientCredentialsToken(
				"acme",
				this.acmeAdminClient.client().clientId(),
				this.acmeAdminClient.rawClientSecret(),
				AdminApiScopes.READ
		);

		// SSRF rejection: loopback & metadata targets must fail with 400 ProblemDetail
		this.mockMvc.perform(post("/api/v1/realms/acme/webhooks")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "name": "Local SSRF",
								  "targetUrl": "http://127.0.0.1:9999/hook",
								  "enabled": true,
								  "eventTypes": ["LOGIN_SUCCESS"]
								}
								"""))
				.andExpect(status().isBadRequest())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		this.mockMvc.perform(post("/api/v1/realms/acme/webhooks")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "name": "Metadata SSRF",
								  "targetUrl": "https://169.254.169.254/latest/meta-data",
								  "enabled": true,
								  "eventTypes": ["LOGIN_SUCCESS"]
								}
								"""))
				.andExpect(status().isBadRequest())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		// Read-only scope cannot create webhook
		this.mockMvc.perform(post("/api/v1/realms/acme/webhooks")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + readOnlyToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "name": "Blocked Hook",
								  "targetUrl": "https://93.184.216.34/hook",
								  "enabled": true,
								  "eventTypes": ["LOGIN_SUCCESS"]
								}
								"""))
				.andExpect(status().isForbidden());

		// Create valid webhook -> 201 Created + one-time signingSecret
		MvcResult createResult = this.mockMvc.perform(post("/api/v1/realms/acme/webhooks")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "name": "SIEM Forwarder",
								  "targetUrl": "https://93.184.216.34/events",
								  "enabled": true,
								  "eventTypes": ["LOGIN_SUCCESS", "LOGIN_FAILURE"]
								}
								"""))
				.andExpect(status().isCreated())
				.andExpect(header().string(HttpHeaders.LOCATION, startsWith("/api/v1/realms/acme/webhooks/")))
				.andExpect(jsonPath("$.name").value("SIEM Forwarder"))
				.andExpect(jsonPath("$.targetUrl").value("https://93.184.216.34/events"))
				.andExpect(jsonPath("$.enabled").value(true))
				.andExpect(jsonPath("$.signingSecret", startsWith("whsec_")))
				.andExpect(jsonPath("$.eventTypes", hasSize(2)))
				.andReturn();

		Map<String, Object> createdBody = parseJson(createResult.getResponse().getContentAsString());
		String webhookId = (String) createdBody.get("id");
		String initialSecret = (String) createdBody.get("signingSecret");
		assertThat(webhookId).isNotBlank();
		assertThat(initialSecret).startsWith("whsec_");

		// List & Get must NOT leak signingSecret or secretEncrypted
		this.mockMvc.perform(get("/api/v1/realms/acme/webhooks")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + readOnlyToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$", hasSize(1)))
				.andExpect(jsonPath("$[0].id").value(webhookId))
				.andExpect(jsonPath("$[0].signingSecret").doesNotExist())
				.andExpect(jsonPath("$[0].secretEncrypted").doesNotExist())
				.andExpect(content().string(not(containsString(initialSecret))));

		this.mockMvc.perform(get("/api/v1/realms/acme/webhooks/" + webhookId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + readOnlyToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.id").value(webhookId))
				.andExpect(jsonPath("$.signingSecret").doesNotExist())
				.andExpect(content().string(not(containsString(initialSecret))));

		// Update webhook
		this.mockMvc.perform(put("/api/v1/realms/acme/webhooks/" + webhookId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "name": "SIEM Forwarder v2",
								  "targetUrl": "https://93.184.216.34/v2/events",
								  "enabled": false,
								  "eventTypes": ["*"]
								}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.name").value("SIEM Forwarder v2"))
				.andExpect(jsonPath("$.enabled").value(false))
				.andExpect(jsonPath("$.eventTypes[0]").value("*"))
				.andExpect(jsonPath("$.signingSecret").doesNotExist());

		// Rotate signing secret -> returns a new one-time secret
		MvcResult rotateResult = this.mockMvc.perform(post("/api/v1/realms/acme/webhooks/" + webhookId + "/rotate-secret")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.id").value(webhookId))
				.andExpect(jsonPath("$.signingSecret", startsWith("whsec_")))
				.andReturn();
		String rotatedSecret = (String) parseJson(rotateResult.getResponse().getContentAsString()).get("signingSecret");
		assertThat(rotatedSecret).isNotEqualTo(initialSecret);

		// Delivery history listing & retry
		UUID failedDeliveryId = UUID.randomUUID();
		UUID succeededDeliveryId = UUID.randomUUID();
		insertDelivery(failedDeliveryId, UUID.fromString(webhookId), this.acmeRealm.id(), "FAILED");
		insertDelivery(succeededDeliveryId, UUID.fromString(webhookId), this.acmeRealm.id(), "SUCCEEDED");

		this.mockMvc.perform(get("/api/v1/realms/acme/webhooks/deliveries")
						.param("webhookId", webhookId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + readOnlyToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$", hasSize(2)));

		// Retry FAILED delivery -> 202 Accepted
		this.mockMvc.perform(post("/api/v1/realms/acme/webhooks/deliveries/" + failedDeliveryId + "/retry")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isAccepted());

		// Retry SUCCEEDED delivery -> 400 Bad Request
		this.mockMvc.perform(post("/api/v1/realms/acme/webhooks/deliveries/" + succeededDeliveryId + "/retry")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isBadRequest())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		// Cross-realm isolation: globex webhook and globex deliveryId must not be accessible from acme
		WebhookWithSecret globexHook = this.webhookService.create(
				this.globexRealm.id(),
				"Globex Hook",
				"https://93.184.216.34/globex",
				true,
				List.of("LOGIN_SUCCESS")
		);
		UUID globexFailedDeliveryId = UUID.randomUUID();
		insertDelivery(globexFailedDeliveryId, globexHook.webhook().id(), this.globexRealm.id(), "FAILED");

		this.mockMvc.perform(get("/api/v1/realms/globex/webhooks")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(get("/api/v1/realms/acme/webhooks/" + globexHook.webhook().id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isNotFound());
		this.mockMvc.perform(post("/api/v1/realms/acme/webhooks/deliveries/" + globexFailedDeliveryId + "/retry")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isNotFound())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		// Delete webhook -> 204 No Content, then 404
		this.mockMvc.perform(delete("/api/v1/realms/acme/webhooks/" + webhookId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isNoContent());

		this.mockMvc.perform(get("/api/v1/realms/acme/webhooks/" + webhookId)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rwToken))
				.andExpect(status().isNotFound());

		// Verify audit events were recorded
		List<String> actions = this.jdbcClient.sql("SELECT action FROM audit_logs WHERE realm_id = :realmId")
				.param("realmId", this.acmeRealm.id())
				.query(String.class)
				.list();
		assertThat(actions).contains(
				AuditAction.WEBHOOK_CREATED.name(),
				AuditAction.WEBHOOK_UPDATED.name(),
				AuditAction.WEBHOOK_SECRET_ROTATED.name(),
				AuditAction.WEBHOOK_DELETED.name()
		);
	}

	@Test
	void deliveriesEndpointFiltersInSqlByWebhookIdStatusAndLimitAndRejectsInvalidStatus() throws Exception {
		String readOnlyToken = obtainClientCredentialsToken(
				"acme",
				this.acmeAdminClient.client().clientId(),
				this.acmeAdminClient.rawClientSecret(),
				AdminApiScopes.READ
		);

		WebhookWithSecret hookA = this.webhookService.create(
				this.acmeRealm.id(),
				"Hook A",
				"https://93.184.216.34/hook-a",
				true,
				List.of("LOGIN_SUCCESS")
		);
		WebhookWithSecret hookB = this.webhookService.create(
				this.acmeRealm.id(),
				"Hook B",
				"https://93.184.216.34/hook-b",
				true,
				List.of("LOGIN_SUCCESS")
		);

		Instant base = Instant.now().minusSeconds(120);
		UUID hookAFailed1 = UUID.randomUUID();
		UUID hookAFailed2 = UUID.randomUUID();
		UUID hookASucceeded = UUID.randomUUID();
		insertDelivery(hookAFailed1, hookA.webhook().id(), this.acmeRealm.id(), "FAILED", base);
		insertDelivery(hookASucceeded, hookA.webhook().id(), this.acmeRealm.id(), "SUCCEEDED", base.plusSeconds(1));
		insertDelivery(hookAFailed2, hookA.webhook().id(), this.acmeRealm.id(), "FAILED", base.plusSeconds(2));

		// Insert 55 newer deliveries on hook B so hook A falls outside a naive top-50 realm query.
		for (int i = 0; i < 55; i++) {
			insertDelivery(
					UUID.randomUUID(),
					hookB.webhook().id(),
					this.acmeRealm.id(),
					"SUCCEEDED",
					base.plusSeconds(10 + i)
			);
		}

		// webhookId=A still finds all 3 deliveries belonging to hook A
		this.mockMvc.perform(get("/api/v1/realms/acme/webhooks/deliveries")
						.param("webhookId", hookA.webhook().id().toString())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + readOnlyToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$", hasSize(3)))
				.andExpect(jsonPath("$[0].id").value(hookAFailed2.toString()))
				.andExpect(jsonPath("$[1].id").value(hookASucceeded.toString()))
				.andExpect(jsonPath("$[2].id").value(hookAFailed1.toString()));

		// Case-insensitive status filtering combined with webhookId
		this.mockMvc.perform(get("/api/v1/realms/acme/webhooks/deliveries")
						.param("webhookId", hookA.webhook().id().toString())
						.param("status", "failed")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + readOnlyToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$", hasSize(2)))
				.andExpect(jsonPath("$[0].status").value("FAILED"))
				.andExpect(jsonPath("$[1].status").value("FAILED"));

		// limit parameter caps result size
		this.mockMvc.perform(get("/api/v1/realms/acme/webhooks/deliveries")
						.param("webhookId", hookB.webhook().id().toString())
						.param("limit", "2")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + readOnlyToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$", hasSize(2)));

		// Invalid status returns 400 ProblemDetail
		this.mockMvc.perform(get("/api/v1/realms/acme/webhooks/deliveries")
						.param("status", "NOT_A_STATUS")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + readOnlyToken))
				.andExpect(status().isBadRequest())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));
	}

	@Test
	void keyApiListsRotatesRevokesWithoutLeakingPrivateMaterialAndEnforcesRealmIsolation() throws Exception {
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

		JwkKey initialAcmeKey = this.jwkKeyService.getOrCreateActiveKey(this.acmeRealm.id());
		JwkKey globexKey = this.jwkKeyService.getOrCreateActiveKey(this.globexRealm.id());

		// List keys -> returns public metadata, NEVER private key parameters
		MvcResult listResult = this.mockMvc.perform(get("/api/v1/realms/acme/keys")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeReadOnlyToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$", hasSize(1)))
				.andExpect(jsonPath("$[0].id").value(initialAcmeKey.id().toString()))
				.andExpect(jsonPath("$[0].kid").value(initialAcmeKey.kid()))
				.andExpect(jsonPath("$[0].algorithm").value("RS256"))
				.andExpect(jsonPath("$[0].status").value("ACTIVE"))
				.andExpect(jsonPath("$[0].active").value(true))
				.andExpect(jsonPath("$[0].revoked").value(false))
				.andExpect(jsonPath("$[0].encryptedPrivateJwk").doesNotExist())
				.andReturn();

		String listJson = listResult.getResponse().getContentAsString();
		assertThat(listJson)
				.doesNotContain("encryptedPrivateJwk")
				.doesNotContain("\"d\":")
				.doesNotContain("\"p\":")
				.doesNotContain("\"q\":");

		// Read-only token cannot rotate or revoke
		this.mockMvc.perform(post("/api/v1/realms/acme/keys/rotate")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeReadOnlyToken))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(post("/api/v1/realms/acme/keys/" + initialAcmeKey.id() + "/revoke")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeReadOnlyToken))
				.andExpect(status().isForbidden());

		// Cross-realm isolation: acme token cannot list globex keys, and globex key ID under acme is 404
		this.mockMvc.perform(get("/api/v1/realms/globex/keys")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeReadOnlyToken))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(get("/api/v1/realms/acme/keys/" + globexKey.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterRwToken))
				.andExpect(status().isNotFound());
		this.mockMvc.perform(post("/api/v1/realms/acme/keys/" + globexKey.id() + "/revoke")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterRwToken))
				.andExpect(status().isNotFound());

		// Rotate key -> 201 Created, new key is ACTIVE, previous key becomes PASSIVE
		MvcResult rotateResult = this.mockMvc.perform(post("/api/v1/realms/acme/keys/rotate")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterRwToken))
				.andExpect(status().isCreated())
				.andExpect(header().string(HttpHeaders.LOCATION, startsWith("/api/v1/realms/acme/keys/")))
				.andExpect(jsonPath("$.status").value("ACTIVE"))
				.andExpect(jsonPath("$.active").value(true))
				.andExpect(jsonPath("$.encryptedPrivateJwk").doesNotExist())
				.andReturn();

		String newKeyId = (String) parseJson(rotateResult.getResponse().getContentAsString()).get("id");
		assertThat(newKeyId).isNotEqualTo(initialAcmeKey.id().toString());

		// Verify previous key is now PASSIVE
		this.mockMvc.perform(get("/api/v1/realms/acme/keys/" + initialAcmeKey.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterRwToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("PASSIVE"))
				.andExpect(jsonPath("$.active").value(false))
				.andExpect(jsonPath("$.revoked").value(false));

		// Revoke previous key -> status becomes REVOKED and removed from public JWKS
		this.mockMvc.perform(post("/api/v1/realms/acme/keys/" + initialAcmeKey.id() + "/revoke")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterRwToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("REVOKED"))
				.andExpect(jsonPath("$.active").value(false))
				.andExpect(jsonPath("$.revoked").value(true))
				.andExpect(jsonPath("$.revokedAt").isNotEmpty());

		assertThat(this.jwkKeyService.getPublicJwkSet(this.acmeRealm.id()).getKeys())
				.noneMatch(jwk -> initialAcmeKey.kid().equals(jwk.getKeyID()));

		// Verify audit events
		List<String> actions = this.jdbcClient.sql("SELECT action FROM audit_logs WHERE realm_id = :realmId")
				.param("realmId", this.acmeRealm.id())
				.query(String.class)
				.list();
		assertThat(actions).contains(AuditAction.JWK_ROTATED.name(), AuditAction.JWK_REVOKED.name());
	}

	@Test
	@SuppressWarnings("unchecked")
	void openApiSpecIncludesWebhookAndKeyEndpoints() throws Exception {
		MvcResult apiDocsResult = this.mockMvc.perform(get("/v3/api-docs"))
				.andExpect(status().isOk())
				.andReturn();

		Map<String, Object> spec = parseJson(apiDocsResult.getResponse().getContentAsString());
		Map<String, Object> paths = (Map<String, Object>) spec.get("paths");
		Set<String> pathKeys = paths.keySet();

		assertThat(pathKeys).contains(
				"/api/v1/realms/{realm}/webhooks",
				"/api/v1/realms/{realm}/webhooks/{webhookId}",
				"/api/v1/realms/{realm}/webhooks/{webhookId}/rotate-secret",
				"/api/v1/realms/{realm}/webhooks/{webhookId}/ping",
				"/api/v1/realms/{realm}/webhooks/deliveries",
				"/api/v1/realms/{realm}/webhooks/deliveries/{deliveryId}/retry",
				"/api/v1/realms/{realm}/keys",
				"/api/v1/realms/{realm}/keys/{keyId}",
				"/api/v1/realms/{realm}/keys/rotate",
				"/api/v1/realms/{realm}/keys/{keyId}/revoke"
		);
	}

	private void insertDelivery(UUID id, UUID webhookId, UUID realmId, String status) {
		insertDelivery(id, webhookId, realmId, status, Instant.now());
	}

	private void insertDelivery(UUID id, UUID webhookId, UUID realmId, String status, Instant createdAt) {
		// Schedule next_attempt_at in the future (matching production retry backoff) so the
		// background WebhookDeliveryWorker cannot race and claim synthetic FAILED rows before
		// the explicit /retry endpoint test runs.
		Instant nextAttemptAt = Instant.now().plusSeconds(300);
		this.jdbcClient.sql("""
				INSERT INTO webhook_deliveries (
					id, webhook_id, realm_id, event_id, event_type, payload, status, attempt_count, next_attempt_at, created_at
				)
				VALUES (:id, :webhookId, :realmId, :eventId, 'LOGIN_SUCCESS', '{}'::jsonb, :status, 1, :nextAttemptAt, :createdAt)
				""")
				.param("id", id)
				.param("webhookId", webhookId)
				.param("realmId", realmId)
				.param("eventId", UUID.randomUUID())
				.param("status", status)
				.param("nextAttemptAt", Timestamp.from(nextAttemptAt))
				.param("createdAt", Timestamp.from(createdAt))
				.update();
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
