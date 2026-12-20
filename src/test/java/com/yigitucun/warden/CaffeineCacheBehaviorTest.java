package com.yigitucun.warden;

import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.nimbusds.jose.jwk.RSAKey;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.infrastructure.OAuth2ClientRepository;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import com.yigitucun.warden.idp.infrastructure.IdentityProviderRepository;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.jwk.domain.JwkKey;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.infrastructure.RealmRepository;
import org.junit.jupiter.api.Test;
import org.springframework.core.env.Environment;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class CaffeineCacheBehaviorTest {

	@Test
	void realmServiceCachesHitsSkipsNegativeCachingAndInvalidatesOnMutation() {
		RealmRepository repository = mock(RealmRepository.class);
		RealmService service = new RealmService(repository);

		UUID realmId = UUID.randomUUID();
		Instant now = Instant.now();
		Realm acme = new Realm(
				realmId, "acme", "Acme Corp", true,
				8, false, false, false, false,
				false, 5, 900, false, false, false, false, now, now
		);
		Realm acmeUpdated = acme.withDisplayName("Acme Updated", now.plusSeconds(10));

		when(repository.findByName("acme")).thenReturn(Optional.of(acme));
		when(repository.findByName("missing")).thenReturn(Optional.empty());
		when(repository.findById(realmId)).thenReturn(Optional.of(acme));
		when(repository.save(any(Realm.class))).thenReturn(acmeUpdated);

		// First lookup hits DB; second lookup by name AND by id both hit cache
		assertThat(service.findByName("acme")).contains(acme);
		assertThat(service.findByName("acme")).contains(acme);
		assertThat(service.findById(realmId)).contains(acme);
		verify(repository, times(1)).findByName("acme");
		verify(repository, times(0)).findById(realmId);

		// Missing realm is NOT negatively cached
		assertThat(service.findByName("missing")).isEmpty();
		assertThat(service.findByName("missing")).isEmpty();
		verify(repository, times(2)).findByName("missing");

		// Mutation immediately invalidates both caches
		when(repository.findByName("acme")).thenReturn(Optional.of(acmeUpdated));
		service.update(realmId, "Acme Updated");
		assertThat(service.findByName("acme")).contains(acmeUpdated);
		verify(repository, times(2)).findByName("acme");
	}

	@Test
	void jwkKeyServiceCachesPublicSetAndSigningKeyAndInvalidatesOnRotation() {
		JwkKeyRepository repository = mock(JwkKeyRepository.class);
		Environment env = mock(Environment.class);
		String keyBase64 = Base64.getEncoder().encodeToString(new byte[32]);
		KeyEncryptionService encryptionService = new KeyEncryptionService(keyBase64, env);
		JwkKeyService service = new JwkKeyService(repository, encryptionService);

		UUID realmId = UUID.randomUUID();
		when(repository.save(any(JwkKey.class))).thenAnswer(inv -> {
			JwkKey k = inv.getArgument(0);
			return new JwkKey(
					k.id() != null ? k.id() : UUID.randomUUID(),
					k.realmId(), k.kid(), k.algorithm(), k.publicJwk(), k.encryptedPrivateJwk(),
					k.active(), k.createdAt(), k.rotatedAt(), k.revokedAt()
			);
		});

		JwkKey key1 = service.generateKey(realmId);
		when(repository.findFirstByRealmIdAndActiveTrueOrderByCreatedAtDesc(realmId)).thenReturn(Optional.of(key1));
		when(repository.findAllByRealmIdOrderByCreatedAtDesc(realmId)).thenReturn(List.of(key1));

		// Cache hits on both signing key and public JWK set
		RSAKey signing1 = service.getActiveSigningJwk(realmId);
		RSAKey signing2 = service.getActiveSigningJwk(realmId);
		assertThat(signing1.getKeyID()).isEqualTo(key1.kid());
		assertThat(signing2.getKeyID()).isEqualTo(key1.kid());
		verify(repository, times(1)).findFirstByRealmIdAndActiveTrueOrderByCreatedAtDesc(realmId);

		assertThat(service.getPublicJwkSet(realmId).getKeys()).hasSize(1);
		assertThat(service.getPublicJwkSet(realmId).getKeys()).hasSize(1);
		verify(repository, times(1)).findAllByRealmIdOrderByCreatedAtDesc(realmId);

		// Rotate key invalidates both caches immediately
		when(repository.findAllByRealmIdAndActiveTrue(realmId)).thenReturn(List.of(key1));
		JwkKey key2 = service.rotateKey(realmId);
		when(repository.findFirstByRealmIdAndActiveTrueOrderByCreatedAtDesc(realmId)).thenReturn(Optional.of(key2));
		when(repository.findAllByRealmIdOrderByCreatedAtDesc(realmId)).thenReturn(List.of(key2, key1));

		assertThat(service.getActiveSigningJwk(realmId).getKeyID()).isEqualTo(key2.kid());
		assertThat(service.getPublicJwkSet(realmId).getKeys()).hasSize(2);
		verify(repository, times(2)).findFirstByRealmIdAndActiveTrueOrderByCreatedAtDesc(realmId);
		verify(repository, times(2)).findAllByRealmIdOrderByCreatedAtDesc(realmId);
	}

	@Test
	void oauth2ClientServiceCachesReadsAndInvalidatesOnStatusToggle() {
		OAuth2ClientRepository repository = mock(OAuth2ClientRepository.class);
		PasswordEncoder passwordEncoder = mock(PasswordEncoder.class);
		OAuth2ClientService service = new OAuth2ClientService(repository, passwordEncoder);

		UUID realmId = UUID.randomUUID();
		UUID recordId = UUID.randomUUID();
		Instant now = Instant.now();
		OAuth2Client client = new OAuth2Client(
				recordId, realmId, "web-app", null, "Web App",
				List.of("none"), List.of("authorization_code"), List.of("https://app.test/cb"), List.of(), List.of("openid"),
				true, false, 300, 3600, true, now, now
		);
		OAuth2Client disabled = client.withEnabled(false, now.plusSeconds(5));

		when(repository.findByRealmIdAndClientId(realmId, "web-app")).thenReturn(Optional.of(client));
		when(repository.save(any(OAuth2Client.class))).thenReturn(disabled);

		assertThat(service.findByClientId(realmId, "web-app")).contains(client);
		assertThat(service.findByClientId(realmId, "web-app")).contains(client);
		assertThat(service.findById(realmId, recordId)).contains(client);
		verify(repository, times(1)).findByRealmIdAndClientId(realmId, "web-app");
		verify(repository, times(0)).findByRealmIdAndId(realmId, recordId);

		// Toggle invalidates cache immediately
		when(repository.findByRealmIdAndClientId(realmId, "web-app")).thenReturn(Optional.of(disabled));
		service.setEnabled(realmId, recordId, false);
		assertThat(service.findByClientId(realmId, "web-app")).contains(disabled);
		verify(repository, times(2)).findByRealmIdAndClientId(realmId, "web-app");
	}

	@Test
	void identityProviderServiceCachesReadsAndInvalidatesOnToggle() {
		IdentityProviderRepository repository = mock(IdentityProviderRepository.class);
		RealmService realmService = mock(RealmService.class);
		KeyEncryptionService keyEncryptionService = mock(KeyEncryptionService.class);
		IdentityProviderService service = new IdentityProviderService(repository, realmService, keyEncryptionService);

		UUID realmId = UUID.randomUUID();
		UUID providerId = UUID.randomUUID();
		Instant now = Instant.now();
		IdentityProvider google = new IdentityProvider(
				providerId, realmId, IdentityProviderType.GOOGLE, "google", "Google",
				true, "google-client", "enc-secret", "openid email profile", true, now, now
		);
		IdentityProvider disabled = google.withEnabled(false, now.plusSeconds(5));

		when(repository.findByRealmIdAndAlias(realmId, "google")).thenReturn(Optional.of(google));
		when(repository.findEnabledByRealmId(realmId)).thenReturn(List.of(google));
		when(repository.update(any(IdentityProvider.class))).thenReturn(disabled);

		assertThat(service.findByAlias(realmId, "google")).contains(google);
		assertThat(service.findByAlias(realmId, "google")).contains(google);
		assertThat(service.findById(realmId, providerId)).contains(google);
		assertThat(service.findEnabledByRealm(realmId)).containsExactly(google);
		assertThat(service.findEnabledByRealm(realmId)).containsExactly(google);
		verify(repository, times(1)).findByRealmIdAndAlias(realmId, "google");
		verify(repository, times(0)).findByRealmIdAndId(realmId, providerId);
		verify(repository, times(1)).findEnabledByRealmId(realmId);

		// Toggle invalidates alias, id, and enabled-list caches immediately
		when(repository.findByRealmIdAndAlias(realmId, "google")).thenReturn(Optional.of(disabled));
		when(repository.findEnabledByRealmId(realmId)).thenReturn(List.of());
		service.setEnabled(realmId, providerId, false);

		assertThat(service.findByAlias(realmId, "google")).contains(disabled);
		assertThat(service.findEnabledByRealm(realmId)).isEmpty();
		verify(repository, times(2)).findByRealmIdAndAlias(realmId, "google");
		verify(repository, times(2)).findEnabledByRealmId(realmId);
	}

}
