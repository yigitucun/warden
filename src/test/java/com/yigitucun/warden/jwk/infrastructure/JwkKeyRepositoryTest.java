package com.yigitucun.warden.jwk.infrastructure;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.jwk.domain.JwkKey;
import com.yigitucun.warden.realm.application.RealmService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.DuplicateKeyException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwkKeyRepositoryTest extends AbstractIntegrationTest {

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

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
		jwkKeyRepository.deleteAll();
		realmService.findAll().stream()
				.filter(realm -> !realm.isMaster())
				.forEach(realm -> realmService.delete(realm.id()));
	}

	@Test
	void savesFindsAndIsolatesKeysByRealm() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		JwkKey older = jwkKeyRepository.save(JwkKey.create(
				realmAId, "kid-1", JwkKey.ALGORITHM_RS256,
				"{\"kty\":\"RSA\",\"kid\":\"kid-1\"}", "v1:enc-1", now.minusSeconds(60)
		).deactivate(now));
		JwkKey active = jwkKeyRepository.save(JwkKey.create(
				realmAId, "kid-2", JwkKey.ALGORITHM_RS256,
				"{\"kty\":\"RSA\",\"kid\":\"kid-2\"}", "v1:enc-2", now
		));

		assertThat(active.id()).isNotNull();
		assertThat(jwkKeyRepository.findByRealmIdAndId(realmAId, active.id())).contains(active);
		assertThat(jwkKeyRepository.findByRealmIdAndKid(realmAId, "kid-2")).contains(active);
		assertThat(jwkKeyRepository.findFirstByRealmIdAndActiveTrueOrderByCreatedAtDesc(realmAId)).contains(active);
		assertThat(jwkKeyRepository.findAllByRealmIdAndActiveTrue(realmAId)).containsExactly(active);
		assertThat(jwkKeyRepository.findAllByRealmIdOrderByCreatedAtDesc(realmAId)).containsExactly(active, older);

		assertThat(jwkKeyRepository.findByRealmIdAndId(realmBId, active.id())).isEmpty();
		assertThat(jwkKeyRepository.findByRealmIdAndKid(realmBId, "kid-2")).isEmpty();
		assertThat(jwkKeyRepository.findFirstByRealmIdAndActiveTrueOrderByCreatedAtDesc(realmBId)).isEmpty();
		assertThat(jwkKeyRepository.findAllByRealmIdOrderByCreatedAtDesc(realmBId)).isEmpty();
	}

	@Test
	void enforcesUniqueKidPerRealmAndAllowsSameKidInDifferentRealms() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		JwkKey realmAKey = jwkKeyRepository.save(JwkKey.create(
				realmAId, "shared-kid", JwkKey.ALGORITHM_RS256,
				"{\"kty\":\"RSA\",\"kid\":\"shared-kid\"}", "v1:enc-a", now
		));
		JwkKey realmBKey = jwkKeyRepository.save(JwkKey.create(
				realmBId, "shared-kid", JwkKey.ALGORITHM_RS256,
				"{\"kty\":\"RSA\",\"kid\":\"shared-kid\"}", "v1:enc-b", now
		));

		assertThat(realmAKey.id()).isNotEqualTo(realmBKey.id());

		assertThatThrownBy(() -> jwkKeyRepository.save(JwkKey.create(
				realmAId, "shared-kid", JwkKey.ALGORITHM_RS256,
				"{\"kty\":\"RSA\",\"kid\":\"shared-kid\"}", "v1:enc-dup", now
		))).isInstanceOf(DuplicateKeyException.class);
	}

	@Test
	void rejectsKeyForNonExistentRealm() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);

		assertThatThrownBy(() -> jwkKeyRepository.save(JwkKey.create(
				UUID.randomUUID(), "orphan-kid", JwkKey.ALGORITHM_RS256,
				"{\"kty\":\"RSA\"}", "v1:enc", now
		))).isInstanceOf(DataIntegrityViolationException.class);
	}

}
