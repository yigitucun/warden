package com.yigitucun.warden.client.application;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.infrastructure.OAuth2ClientRepository;
import com.yigitucun.warden.realm.application.RealmService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OAuth2ClientServiceIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private OAuth2ClientRepository clientRepository;

	@Autowired
	private RealmService realmService;

	@Autowired
	private JdbcClient jdbcClient;

	private UUID realmAId;
	private UUID realmBId;

	@BeforeEach
	void setUp() {
		realmAId = realmService.create("acme", "Acme Corp").id();
		realmBId = realmService.create("globex", "Globex Corp").id();
	}

	@AfterEach
	void tearDown() {
		clientRepository.deleteAll();
		realmService.findAll().stream()
				.filter(realm -> !realm.isMaster())
				.forEach(realm -> realmService.delete(realm.id()));
	}

	@Test
	void supportsFullConfidentialClientLifecycleWithFastSha256SecretHashingAndRotation() {
		OAuth2ClientSettings initialSettings = new OAuth2ClientSettings(
				"Acme Web App",
				List.of("client_secret_basic"),
				List.of("authorization_code", "refresh_token"),
				List.of("https://app.acme.com/callback", "http://localhost:8080/callback"),
				List.of("https://app.acme.com/logout"),
				List.of("openid", "profile"),
				true,
				false,
				900,
				2_592_000
		);

		OAuth2ClientWithSecret created = clientService.create(realmAId, "acme-web", initialSettings);
		OAuth2Client client = created.client();
		String initialSecret = created.rawClientSecret();

		assertThat(client.id()).isNotNull();
		assertThat(initialSecret).isNotBlank();
		assertThat(client.clientSecretHash()).startsWith("{sha256}").hasSize(72);
		assertThat(client.clientSecretHash()).isNotEqualTo(initialSecret);
		assertThat(client.toString()).doesNotContain(client.clientSecretHash()).contains("[REDACTED]");

		assertThat(clientService.verifySecret(realmAId, client.id(), initialSecret)).isTrue();
		assertThat(clientService.verifySecret(realmAId, client.id(), "wrong-secret")).isFalse();
		assertThat(clientService.findById(realmAId, client.id())).contains(client);
		assertThat(clientService.findByClientId(realmAId, "acme-web")).contains(client);
		assertThat(clientService.findAllByRealm(realmAId)).containsExactly(client);

		OAuth2ClientSettings updatedSettings = new OAuth2ClientSettings(
				"Acme Web App v2",
				List.of("client_secret_basic", "client_secret_post"),
				List.of("authorization_code", "refresh_token"),
				List.of("https://app.acme.com/v2/callback"),
				List.of("https://app.acme.com/v2/logout"),
				List.of("openid", "profile", "email"),
				true,
				true,
				1800,
				86_400
		);
		OAuth2Client updated = clientService.update(realmAId, client.id(), updatedSettings);
		assertThat(updated.clientName()).isEqualTo("Acme Web App v2");
		assertThat(updated.requireConsent()).isTrue();
		assertThat(updated.accessTokenTtlSeconds()).isEqualTo(1800);
		assertThat(clientService.verifySecret(realmAId, client.id(), initialSecret)).isTrue();

		OAuth2ClientWithSecret rotated = clientService.rotateSecret(realmAId, client.id());
		assertThat(rotated.rawClientSecret()).isNotBlank().isNotEqualTo(initialSecret);
		assertThat(rotated.client().clientSecretHash()).startsWith("{sha256}").hasSize(72);
		assertThat(clientService.verifySecret(realmAId, client.id(), initialSecret)).isFalse();
		assertThat(clientService.verifySecret(realmAId, client.id(), rotated.rawClientSecret())).isTrue();

		OAuth2Client disabled = clientService.setEnabled(realmAId, client.id(), false);
		assertThat(disabled.enabled()).isFalse();

		clientService.delete(realmAId, client.id());
		assertThat(clientService.findById(realmAId, client.id())).isEmpty();
	}

	@Test
	void usesArgon2ForCallerProvidedSecretsAndPreservesLegacyArgon2HashVerification() {
		OAuth2ClientSettings settings = new OAuth2ClientSettings(
				"Imported Client",
				List.of("client_secret_basic"),
				List.of("client_credentials"),
				List.of(),
				List.of(),
				List.of("api:read"),
				false,
				false,
				900,
				3600
		);

		// Explicit caller/import-provided secret stays hashed with Argon2
		OAuth2ClientWithSecret imported = clientService.createWithSecret(
				realmAId, "imported-client", settings, "custom-low-entropy-secret");
		assertThat(imported.client().clientSecretHash()).startsWith("{argon2}$argon2id$");
		assertThat(clientService.verifySecret(realmAId, imported.client().id(), "custom-low-entropy-secret")).isTrue();
		assertThat(clientService.verifySecret(realmAId, imported.client().id(), "wrong-secret")).isFalse();

		// Legacy unprefixed $argon2id$ hash stored directly in DB remains verifiable
		String legacyUnprefixedHash = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8().encode("legacy-secret-123");
		assertThat(legacyUnprefixedHash).startsWith("$argon2id$");
		jdbcClient.sql("UPDATE oauth2_clients SET client_secret_hash = :hash WHERE id = :id")
				.param("hash", legacyUnprefixedHash)
				.param("id", imported.client().id())
				.update();
		clientService.clearCache();

		assertThat(clientService.verifySecret(realmAId, imported.client().id(), "legacy-secret-123")).isTrue();
		assertThat(clientService.verifySecret(realmAId, imported.client().id(), "wrong-secret")).isFalse();
	}

	@Test
	void supportsPublicClientLifecycleAndEnforcesPkce() {
		OAuth2ClientSettings publicSettings = new OAuth2ClientSettings(
				"Acme SPA",
				List.of("none"),
				List.of("authorization_code"),
				List.of("https://spa.acme.com/callback"),
				List.of(),
				List.of("openid"),
				true,
				false,
				900,
				3600
		);

		OAuth2ClientWithSecret created = clientService.create(realmAId, "acme-spa", publicSettings);
		assertThat(created.rawClientSecret()).isNull();
		assertThat(created.client().clientSecretHash()).isNull();
		assertThat(created.client().isPublic()).isTrue();
		assertThat(clientService.verifySecret(realmAId, created.client().id(), "anything")).isFalse();

		assertThatThrownBy(() -> clientService.rotateSecret(realmAId, created.client().id()))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void allowsSameClientIdInDifferentRealmsAndRejectsDuplicateInSameRealm() {
		OAuth2ClientSettings settings = new OAuth2ClientSettings(
				"Shared App",
				List.of("client_secret_basic"),
				List.of("client_credentials"),
				List.of(),
				List.of(),
				List.of("api:read"),
				false,
				false,
				900,
				3600
		);

		OAuth2Client realmAClient = clientService.create(realmAId, "shared-client", settings).client();
		OAuth2Client realmBClient = clientService.create(realmBId, "shared-client", settings).client();

		assertThat(realmAClient.id()).isNotEqualTo(realmBClient.id());
		assertThat(clientService.findAllByRealm(realmAId)).containsExactly(realmAClient);
		assertThat(clientService.findAllByRealm(realmBId)).containsExactly(realmBClient);

		assertThatThrownBy(() -> clientService.create(realmAId, "shared-client", settings))
				.isInstanceOf(OAuth2ClientAlreadyExistsException.class);
	}

	@Test
	void preventsCrossRealmReadUpdateRotateVerifyAndDelete() {
		OAuth2ClientSettings settings = new OAuth2ClientSettings(
				"Acme Confidential",
				List.of("client_secret_basic"),
				List.of("authorization_code"),
				List.of("https://app.acme.com/callback"),
				List.of(),
				List.of("openid"),
				true,
				false,
				900,
				3600
		);

		OAuth2ClientWithSecret created = clientService.create(realmAId, "acme-app", settings);
		OAuth2Client realmAClient = created.client();

		assertThat(clientService.findById(realmBId, realmAClient.id())).isEmpty();
		assertThat(clientService.findByClientId(realmBId, "acme-app")).isEmpty();
		assertThat(clientService.findAllByRealm(realmBId)).isEmpty();
		assertThat(clientService.verifySecret(realmBId, realmAClient.id(), created.rawClientSecret())).isFalse();

		assertThatThrownBy(() -> clientService.getById(realmBId, realmAClient.id()))
				.isInstanceOf(OAuth2ClientNotFoundException.class);
		assertThatThrownBy(() -> clientService.update(realmBId, realmAClient.id(), settings))
				.isInstanceOf(OAuth2ClientNotFoundException.class);
		assertThatThrownBy(() -> clientService.rotateSecret(realmBId, realmAClient.id()))
				.isInstanceOf(OAuth2ClientNotFoundException.class);
		assertThatThrownBy(() -> clientService.setEnabled(realmBId, realmAClient.id(), false))
				.isInstanceOf(OAuth2ClientNotFoundException.class);
		assertThatThrownBy(() -> clientService.delete(realmBId, realmAClient.id()))
				.isInstanceOf(OAuth2ClientNotFoundException.class);

		assertThat(clientService.getById(realmAId, realmAClient.id())).isEqualTo(realmAClient);
		assertThat(clientService.verifySecret(realmAId, realmAClient.id(), created.rawClientSecret())).isTrue();
	}

}
