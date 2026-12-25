package com.yigitucun.warden.client.infrastructure;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.realm.application.RealmService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.DuplicateKeyException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OAuth2ClientRepositoryTest extends AbstractIntegrationTest {

	@Autowired
	private OAuth2ClientRepository clientRepository;

	@Autowired
	private RealmService realmService;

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
	void savesAndFindsConfidentialAndPublicClientsWithinRealm() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		OAuth2Client confidential = clientRepository.save(OAuth2Client.create(
				realmAId,
				"web-app",
				"$argon2id$hashed-secret",
				"Web Application",
				List.of("client_secret_basic", "client_secret_post"),
				List.of("authorization_code", "refresh_token"),
				List.of("https://app.acme.com/callback", "http://localhost:8080/callback"),
				List.of("https://app.acme.com/logout"),
				List.of("openid", "profile", "email"),
				true,
				false,
				900,
				2_592_000,
				now
		));

		OAuth2Client publicClient = clientRepository.save(OAuth2Client.create(
				realmAId,
				"spa-app",
				null,
				"SPA Application",
				List.of("none"),
				List.of("authorization_code"),
				List.of("https://spa.acme.com/callback"),
				List.of(),
				List.of("openid"),
				true,
				true,
				600,
				86_400,
				now
		));

		assertThat(confidential.id()).isNotNull();
		assertThat(clientRepository.findByRealmIdAndId(realmAId, confidential.id())).contains(confidential);
		assertThat(clientRepository.findByRealmIdAndClientId(realmAId, "web-app")).contains(confidential);
		assertThat(clientRepository.existsByRealmIdAndClientId(realmAId, "web-app")).isTrue();

		assertThat(publicClient.id()).isNotNull();
		assertThat(publicClient.clientSecretHash()).isNull();
		assertThat(clientRepository.findByRealmIdAndId(realmAId, publicClient.id())).contains(publicClient);
	}

	@Test
	void listsClientsOrderedByClientIdWithinRealmOnly() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		OAuth2Client zeta = clientRepository.save(sampleClient(realmAId, "zeta-app", now));
		OAuth2Client alpha = clientRepository.save(sampleClient(realmAId, "alpha-app", now));
		OAuth2Client beta = clientRepository.save(sampleClient(realmBId, "beta-app", now));

		assertThat(clientRepository.findAllByRealmIdOrderByClientIdAsc(realmAId))
				.containsExactly(alpha, zeta);
		assertThat(clientRepository.findAllByRealmIdOrderByClientIdAsc(realmBId))
				.containsExactly(beta);
	}

	@Test
	void rejectsDuplicateClientIdInSameRealm() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		clientRepository.save(sampleClient(realmAId, "web-app", now));

		assertThatThrownBy(() -> clientRepository.save(sampleClient(realmAId, "web-app", now)))
				.isInstanceOf(DuplicateKeyException.class);
	}

	@Test
	void allowsSameClientIdInDifferentRealms() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		OAuth2Client realmAClient = clientRepository.save(sampleClient(realmAId, "web-app", now));
		OAuth2Client realmBClient = clientRepository.save(sampleClient(realmBId, "web-app", now));

		assertThat(realmAClient.id()).isNotNull();
		assertThat(realmBClient.id()).isNotNull();
		assertThat(realmAClient.id()).isNotEqualTo(realmBClient.id());
	}

	@Test
	void isolatesClientsAcrossRealms() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		OAuth2Client realmAClient = clientRepository.save(sampleClient(realmAId, "web-app", now));

		assertThat(clientRepository.findByRealmIdAndId(realmBId, realmAClient.id())).isEmpty();
		assertThat(clientRepository.findByRealmIdAndClientId(realmBId, "web-app")).isEmpty();
		assertThat(clientRepository.existsByRealmIdAndClientId(realmBId, "web-app")).isFalse();
		assertThat(clientRepository.findAllByRealmIdOrderByClientIdAsc(realmBId)).isEmpty();
	}

	@Test
	void rejectsClientForNonExistentRealmAndInvalidTtls() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);

		assertThatThrownBy(() -> clientRepository.save(sampleClient(UUID.randomUUID(), "orphan-app", now)))
				.isInstanceOf(DataIntegrityViolationException.class);

		OAuth2Client invalidTtl = OAuth2Client.create(
				realmAId, "bad-ttl", null, "Bad TTL",
				List.of("none"), List.of("authorization_code"),
				List.of("https://app.acme.com/cb"), List.of(), List.of("openid"),
				true, false, 0, 3600, now
		);
		assertThatThrownBy(() -> clientRepository.save(invalidTtl))
				.isInstanceOf(DataIntegrityViolationException.class);
	}

	@Test
	void persistsAndLoadsNativeApplicationIds() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		String fingerprint = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
		OAuth2Client saved = clientRepository.save(OAuth2Client.create(
				realmAId,
				"native-mobile",
				null,
				"Native Mobile",
				List.of("none"),
				List.of("authorization_code", "refresh_token"),
				List.of("com.acme.app://callback"),
				List.of(),
				List.of("openid"),
				true,
				false,
				false,
				900,
				2_592_000,
				OAuth2ApplicationType.NATIVE,
				true,
				"Mobile client",
				List.of(),
				null,
				null,
				null,
				null,
				null,
				"AB12CD34EF",
				"com.acme.ios",
				"com.acme.android",
				fingerprint,
				now
		));

		OAuth2Client loaded = clientRepository.findByRealmIdAndId(realmAId, saved.id()).orElseThrow();
		assertThat(loaded.iosTeamId()).isEqualTo("AB12CD34EF");
		assertThat(loaded.iosBundleId()).isEqualTo("com.acme.ios");
		assertThat(loaded.androidPackageName()).isEqualTo("com.acme.android");
		assertThat(loaded.androidSha256Fingerprints()).isEqualTo(fingerprint);
	}

	private static OAuth2Client sampleClient(UUID realmId, String clientId, Instant now) {
		return OAuth2Client.create(
				realmId,
				clientId,
				"$argon2id$hash",
				clientId + " Name",
				List.of("client_secret_basic"),
				List.of("authorization_code"),
				List.of("https://app.example.com/callback"),
				List.of(),
				List.of("openid"),
				true,
				false,
				900,
				2_592_000,
				now
		);
	}

}
