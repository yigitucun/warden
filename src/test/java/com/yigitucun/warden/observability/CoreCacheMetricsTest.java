package com.yigitucun.warden.observability;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.infrastructure.OAuth2ClientRepository;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.jwk.domain.JwkKey;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.infrastructure.RealmRepository;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class CoreCacheMetricsTest {

	@Test
	void bindsAllCoreCaffeineCachesToSharedRegistryWithoutDuplicatesAndRecordsHitsAndMisses() {
		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		@SuppressWarnings("unchecked")
		ObjectProvider<MeterRegistry> registryProvider = mock(ObjectProvider.class);
		when(registryProvider.getIfAvailable()).thenReturn(registry);

		RealmRepository realmRepository = mock(RealmRepository.class);
		UUID realmId = UUID.randomUUID();
		Realm acme = mock(Realm.class);
		when(acme.id()).thenReturn(realmId);
		when(acme.name()).thenReturn("acme");
		when(realmRepository.findByName("acme")).thenReturn(Optional.of(acme));
		RealmService realmService = new RealmService(
				realmRepository, null, CacheInvalidationService.noop(), null, null, registryProvider
		);

		OAuth2ClientRepository clientRepository = mock(OAuth2ClientRepository.class);
		UUID clientId = UUID.randomUUID();
		OAuth2Client client = mock(OAuth2Client.class);
		when(client.id()).thenReturn(clientId);
		when(client.realmId()).thenReturn(realmId);
		when(client.clientId()).thenReturn("web-app");
		when(clientRepository.findByRealmIdAndClientId(realmId, "web-app")).thenReturn(Optional.of(client));
		OAuth2ClientService clientService = new OAuth2ClientService(
				clientRepository,
				null,
				null,
				mock(PasswordEncoder.class),
				CacheInvalidationService.noop(),
				null,
				null,
				registryProvider,
				false
		);

		JwkKeyRepository jwkKeyRepository = mock(JwkKeyRepository.class);
		KeyEncryptionService keyEncryptionService = mock(KeyEncryptionService.class);
		when(jwkKeyRepository.findAllByRealmIdOrderByCreatedAtDesc(realmId)).thenReturn(List.<JwkKey>of());
		JwkKeyService jwkKeyService = new JwkKeyService(
				jwkKeyRepository, keyEncryptionService, CacheInvalidationService.noop(), null, registryProvider
		);

		// Trigger 1 miss + 1 hit on RealmService caches
		assertThat(realmService.findByName("acme")).isPresent();
		assertThat(realmService.findByName("acme")).isPresent();
		assertThat(realmService.findById(realmId)).isPresent();

		// Trigger 1 miss + 1 hit on OAuth2ClientCache
		assertThat(clientService.findByClientId(realmId, "web-app")).isPresent();
		assertThat(clientService.findByClientId(realmId, "web-app")).isPresent();

		// Trigger 1 miss on JwkKeyService public set cache
		assertThat(jwkKeyService.getPublicJwkSet(realmId).getKeys()).isEmpty();

		List<String> expectedCacheNames = List.of(
				RealmService.CACHE_METRIC_BY_ID,
				RealmService.CACHE_METRIC_BY_NAME,
				"warden.oauth2_client.by_id",
				"warden.oauth2_client.by_client_id",
				"warden.oauth2_client.known_ids",
				"warden.oauth2_client.allowed_web_origins",
				JwkKeyService.CACHE_METRIC_PUBLIC_SET,
				JwkKeyService.CACHE_METRIC_ACTIVE_SIGNING
		);
		for (String cacheName : expectedCacheNames) {
			assertThat(registry.find("cache.size").tag("cache", cacheName).gauge())
					.as("cache.size gauge for %s", cacheName)
					.isNotNull();
			assertThat(registry.find("cache.gets").tag("cache", cacheName).tag("result", "hit").functionCounter())
					.as("cache.gets hit counter for %s", cacheName)
					.isNotNull();
			assertThat(registry.find("cache.gets").tag("cache", cacheName).tag("result", "miss").functionCounter())
					.as("cache.gets miss counter for %s", cacheName)
					.isNotNull();
		}

		assertThat(registry.get("cache.gets")
				.tag("cache", RealmService.CACHE_METRIC_BY_NAME)
				.tag("result", "miss").functionCounter().count()).isEqualTo(1.0);
		assertThat(registry.get("cache.gets")
				.tag("cache", RealmService.CACHE_METRIC_BY_NAME)
				.tag("result", "hit").functionCounter().count()).isEqualTo(1.0);
		assertThat(registry.get("cache.gets")
				.tag("cache", RealmService.CACHE_METRIC_BY_ID)
				.tag("result", "hit").functionCounter().count()).isEqualTo(1.0);
		assertThat(registry.get("cache.gets")
				.tag("cache", "warden.oauth2_client.by_client_id")
				.tag("result", "miss").functionCounter().count()).isEqualTo(1.0);
		assertThat(registry.get("cache.gets")
				.tag("cache", "warden.oauth2_client.by_client_id")
				.tag("result", "hit").functionCounter().count()).isEqualTo(1.0);
		assertThat(registry.get("cache.gets")
				.tag("cache", JwkKeyService.CACHE_METRIC_PUBLIC_SET)
				.tag("result", "miss").functionCounter().count()).isEqualTo(1.0);
	}

}
