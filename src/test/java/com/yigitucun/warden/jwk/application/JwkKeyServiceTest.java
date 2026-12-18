package com.yigitucun.warden.jwk.application;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.yigitucun.warden.jwk.domain.JwkKey;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class JwkKeyServiceTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-04-15T12:00:00Z");

	@Mock
	private JwkKeyRepository jwkKeyRepository;

	private KeyEncryptionService keyEncryptionService;
	private JwkKeyService jwkKeyService;
	private UUID realmId;

	@BeforeEach
	void setUp() {
		byte[] masterKey = new byte[32];
		new SecureRandom().nextBytes(masterKey);
		keyEncryptionService = new KeyEncryptionService(masterKey);
		jwkKeyService = new JwkKeyService(jwkKeyRepository, keyEncryptionService, Clock.fixed(FIXED_NOW, ZoneOffset.UTC));
		realmId = UUID.randomUUID();
	}

	@Test
	void generateKeyCreatesRsa2048Rs256KeyWithEncryptedPrivateJwkAndMasksToString() throws Exception {
		when(jwkKeyRepository.save(any(JwkKey.class))).thenAnswer(invocation -> {
			JwkKey input = invocation.getArgument(0);
			return new JwkKey(
					UUID.randomUUID(),
					input.realmId(),
					input.kid(),
					input.algorithm(),
					input.publicJwk(),
					input.encryptedPrivateJwk(),
					input.active(),
					input.createdAt(),
					input.rotatedAt(),
					input.revokedAt()
			);
		});

		JwkKey generated = jwkKeyService.generateKey(realmId);

		assertThat(generated.id()).isNotNull();
		assertThat(generated.realmId()).isEqualTo(realmId);
		assertThat(generated.kid()).isNotBlank();
		assertThat(generated.algorithm()).isEqualTo("RS256");
		assertThat(generated.active()).isTrue();
		assertThat(generated.createdAt()).isEqualTo(FIXED_NOW);
		assertThat(generated.rotatedAt()).isNull();
		assertThat(generated.encryptedPrivateJwk()).startsWith("v1:");
		assertThat(generated.toString())
				.doesNotContain(generated.encryptedPrivateJwk())
				.contains("encryptedPrivateJwk=[REDACTED]");

		RSAKey publicKey = RSAKey.parse(generated.publicJwk());
		assertThat(publicKey.isPrivate()).isFalse();
		assertThat(publicKey.getKeyID()).isEqualTo(generated.kid());
		assertThat(publicKey.getKeyUse()).isEqualTo(KeyUse.SIGNATURE);
		assertThat(publicKey.getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
		assertThat(publicKey.size()).isEqualTo(2048);

		RSAKey decryptedPrivateKey = RSAKey.parse(keyEncryptionService.decrypt(generated.encryptedPrivateJwk()));
		assertThat(decryptedPrivateKey.isPrivate()).isTrue();
		assertThat(decryptedPrivateKey.getKeyID()).isEqualTo(generated.kid());
		assertThat(decryptedPrivateKey.getModulus()).isEqualTo(publicKey.getModulus());
	}

	@Test
	void getOrCreateActiveKeyReusesExistingActiveKeyWithoutGeneratingNewOne() {
		JwkKey existing = new JwkKey(
				UUID.randomUUID(), realmId, "existing-kid", "RS256",
				"{}", "v1:encrypted", true, FIXED_NOW, null, null
		);
		when(jwkKeyRepository.findFirstByRealmIdAndActiveTrueOrderByCreatedAtDesc(realmId))
				.thenReturn(Optional.of(existing));

		JwkKey resolved = jwkKeyService.getOrCreateActiveKey(realmId);

		assertThat(resolved).isEqualTo(existing);
		verify(jwkKeyRepository, never()).save(any());
	}

	@Test
	void getOrCreateActiveKeyLazilyGeneratesKeyWhenNoneActive() {
		when(jwkKeyRepository.findFirstByRealmIdAndActiveTrueOrderByCreatedAtDesc(realmId))
				.thenReturn(Optional.empty());
		when(jwkKeyRepository.save(any(JwkKey.class))).thenAnswer(invocation -> invocation.getArgument(0));

		JwkKey resolved = jwkKeyService.getOrCreateActiveKey(realmId);

		assertThat(resolved.realmId()).isEqualTo(realmId);
		assertThat(resolved.active()).isTrue();
		verify(jwkKeyRepository, times(1)).save(any(JwkKey.class));
	}

	@Test
	void rotateKeyDeactivatesPreviousActiveKeysAndCreatesNewActiveKey() {
		JwkKey previous = new JwkKey(
				UUID.randomUUID(), realmId, "old-kid", "RS256",
				"{}", "v1:old-encrypted", true, FIXED_NOW.minusSeconds(3600), null, null
		);
		when(jwkKeyRepository.findAllByRealmIdAndActiveTrue(realmId)).thenReturn(List.of(previous));
		when(jwkKeyRepository.save(any(JwkKey.class))).thenAnswer(invocation -> invocation.getArgument(0));

		JwkKey rotated = jwkKeyService.rotateKey(realmId);

		ArgumentCaptor<JwkKey> savedCaptor = ArgumentCaptor.forClass(JwkKey.class);
		verify(jwkKeyRepository, times(2)).save(savedCaptor.capture());

		JwkKey deactivated = savedCaptor.getAllValues().get(0);
		assertThat(deactivated.id()).isEqualTo(previous.id());
		assertThat(deactivated.kid()).isEqualTo("old-kid");
		assertThat(deactivated.active()).isFalse();
		assertThat(deactivated.rotatedAt()).isEqualTo(FIXED_NOW);

		assertThat(rotated.active()).isTrue();
		assertThat(rotated.rotatedAt()).isNull();
		assertThat(rotated.kid()).isNotEqualTo("old-kid");
	}

	@Test
	void getPublicJwkSetReturnsOnlyPublicKeysForRealm() {
		when(jwkKeyRepository.save(any(JwkKey.class))).thenAnswer(invocation -> invocation.getArgument(0));
		JwkKey key1 = jwkKeyService.generateKey(realmId);
		JwkKey key2 = jwkKeyService.generateKey(realmId).deactivate(FIXED_NOW);

		when(jwkKeyRepository.findAllByRealmIdOrderByCreatedAtDesc(realmId)).thenReturn(List.of(key1, key2));

		JWKSet jwkSet = jwkKeyService.getPublicJwkSet(realmId);

		assertThat(jwkSet.getKeys()).hasSize(2);
		assertThat(jwkSet.getKeys()).allSatisfy(jwk -> assertThat(jwk.isPrivate()).isFalse());
		assertThat(jwkSet.getKeys().stream().map(JWK::getKeyID))
				.containsExactly(key1.kid(), key2.kid());
	}

	@Test
	void revokeKeyDeactivatesAndMarksKeyRevokedAndExcludesFromPublicJwks() {
		when(jwkKeyRepository.save(any(JwkKey.class))).thenAnswer(invocation -> invocation.getArgument(0));
		JwkKey activeKey = jwkKeyService.generateKey(realmId);
		UUID keyId = UUID.randomUUID();
		JwkKey persisted = new JwkKey(
				keyId, realmId, activeKey.kid(), activeKey.algorithm(),
				activeKey.publicJwk(), activeKey.encryptedPrivateJwk(),
				true, FIXED_NOW.minusSeconds(600), null, null
		);
		when(jwkKeyRepository.findByRealmIdAndId(realmId, keyId)).thenReturn(Optional.of(persisted));

		JwkKey revoked = jwkKeyService.revokeKey(realmId, keyId);

		assertThat(revoked.active()).isFalse();
		assertThat(revoked.isRevoked()).isTrue();
		assertThat(revoked.revokedAt()).isEqualTo(FIXED_NOW);
		assertThat(revoked.rotatedAt()).isEqualTo(FIXED_NOW);

		when(jwkKeyRepository.findAllByRealmIdOrderByCreatedAtDesc(realmId)).thenReturn(List.of(revoked));
		assertThat(jwkKeyService.getPublicJwkSet(realmId).getKeys()).isEmpty();
	}

	@Test
	void rejectsNullRealmId() {
		assertThatThrownBy(() -> jwkKeyService.generateKey(null)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> jwkKeyService.getOrCreateActiveKey(null)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> jwkKeyService.getActiveSigningJwk(null)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> jwkKeyService.rotateKey(null)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> jwkKeyService.getPublicJwkSet(null)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> jwkKeyService.findAllByRealm(null)).isInstanceOf(IllegalArgumentException.class);
	}

}
