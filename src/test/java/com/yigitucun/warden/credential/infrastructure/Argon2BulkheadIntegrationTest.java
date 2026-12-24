package com.yigitucun.warden.credential.infrastructure;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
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
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
@TestPropertySource(properties = {
		"warden.security.argon2.max-concurrency=1",
		"warden.security.argon2.acquire-timeout-ms=50"
})
class Argon2BulkheadIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private Argon2Bulkhead argon2Bulkhead;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm acme;
	private User alice;
	private OAuth2ClientWithSecret sha256Client;
	private OAuth2ClientWithSecret argon2Client;
	private OAuth2ClientWithSecret legacyArgon2Client;

	@BeforeEach
	void setUp() {
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		this.acme = this.realmService.create("bulkhead-" + suffix, "Bulkhead Realm");
		this.alice = this.userService.create(this.acme.id(), "alice", "alice@bulkhead.test", "Alice", "Test");
		this.credentialService.setPassword(this.acme.id(), this.alice.id(), "CorrectPass123!");

		OAuth2ClientSettings ccSettings = new OAuth2ClientSettings(
				"CC Client",
				List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
				List.of(),
				List.of(),
				List.of("api:read"),
				false,
				false,
				600,
				3600
		);

		// 1. Server-generated client secret -> fast {sha256} hash
		this.sha256Client = this.clientService.create(this.acme.id(), "fast-sha256-client", ccSettings);
		assertThat(this.sha256Client.client().clientSecretHash()).startsWith("{sha256}");

		// 2. Explicit caller-provided secret -> {argon2}$argon2id$ hash
		this.argon2Client = this.clientService.createWithSecret(
				this.acme.id(), "argon2-client", ccSettings, "custom-secret-123");
		assertThat(this.argon2Client.client().clientSecretHash()).startsWith("{argon2}$argon2id$");

		// 3. Legacy unprefixed $argon2id$ hash in DB -> backward compatible
		this.legacyArgon2Client = this.clientService.createWithSecret(
				this.acme.id(), "legacy-argon2-client", ccSettings, "legacy-secret-456");
		String legacyHash = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8().encode("legacy-secret-456");
		this.jdbcClient.sql("UPDATE oauth2_clients SET client_secret_hash = :hash WHERE id = :id")
				.param("hash", legacyHash)
				.param("id", this.legacyArgon2Client.client().id())
				.update();
		this.clientService.clearCache();
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM oauth2_authorizations WHERE realm_id = :id").param("id", this.acme.id()).update();
		this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :id").param("id", this.acme.id()).update();
		this.jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :id").param("id", this.acme.id()).update();
		this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :id").param("id", this.acme.id()).update();
		this.userService.findAllByRealm(this.acme.id()).forEach(u -> {
			this.credentialService.deleteAllForUser(this.acme.id(), u.id());
			this.userService.delete(this.acme.id(), u.id());
		});
		this.realmService.findById(this.acme.id()).ifPresent(r -> this.realmService.delete(r.id()));
	}

	@Test
	void loginAndArgon2TokenEndpointsReturn503WithRetryAfterWhenSaturatedWhileSha256TokenStillSucceeds() throws Exception {
		// Verify legacy unprefixed $argon2id$ and {argon2} clients both authenticate normally when bulkhead has capacity
		mockMvc.perform(post("/realms/" + this.acme.name() + "/oauth2/token")
						.header(HttpHeaders.AUTHORIZATION, basicAuth("legacy-argon2-client", "legacy-secret-456"))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", "api:read"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.access_token").isNotEmpty());

		mockMvc.perform(post("/realms/" + this.acme.name() + "/oauth2/token")
						.header(HttpHeaders.AUTHORIZATION, basicAuth("argon2-client", "custom-secret-123"))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", "api:read"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.access_token").isNotEmpty());

		// Saturate the Argon2 bulkhead semaphore (max-concurrency=1)
		this.argon2Bulkhead.semaphore().acquire();
		try {
			// 1. Form login returns 503 + Retry-After (NOT 500)
			mockMvc.perform(post("/realms/" + this.acme.name() + "/login")
							.with(csrf())
							.header(HttpHeaders.ACCEPT, MediaType.TEXT_HTML_VALUE)
							.param("username", "alice")
							.param("password", "CorrectPass123!"))
					.andExpect(status().isServiceUnavailable())
					.andExpect(header().exists(HttpHeaders.RETRY_AFTER))
					.andExpect(content().string(containsString("503")));

			// 2. OAuth2 token endpoint for Argon2-hashed client returns 503 + Retry-After + RFC 6749 error JSON
			mockMvc.perform(post("/realms/" + this.acme.name() + "/oauth2/token")
							.header(HttpHeaders.AUTHORIZATION, basicAuth("argon2-client", "custom-secret-123"))
							.contentType(MediaType.APPLICATION_FORM_URLENCODED)
							.param("grant_type", "client_credentials")
							.param("scope", "api:read"))
					.andExpect(status().isServiceUnavailable())
					.andExpect(header().exists(HttpHeaders.RETRY_AFTER))
					.andExpect(jsonPath("$.error").value("temporarily_unavailable"));

			// 3. Server-generated {sha256} client STILL succeeds with 200 OK while Argon2 is 100% saturated!
			mockMvc.perform(post("/realms/" + this.acme.name() + "/oauth2/token")
							.header(HttpHeaders.AUTHORIZATION,
									basicAuth("fast-sha256-client", this.sha256Client.rawClientSecret()))
							.contentType(MediaType.APPLICATION_FORM_URLENCODED)
							.param("grant_type", "client_credentials")
							.param("scope", "api:read"))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.access_token").isNotEmpty());
		}
		finally {
			this.argon2Bulkhead.semaphore().release();
		}
	}

	private static String basicAuth(String clientId, String clientSecret) {
		String raw = clientId + ":" + clientSecret;
		return "Basic " + Base64.getEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
	}

}
