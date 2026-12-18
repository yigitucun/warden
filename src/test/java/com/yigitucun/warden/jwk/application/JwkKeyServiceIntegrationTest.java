package com.yigitucun.warden.jwk.application;

import java.util.List;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.jwk.domain.JwkKey;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwkKeyServiceIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private JwkKeyService jwkKeyService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private JWKSource<SecurityContext> jwkSource;

	@Autowired
	private RealmService realmService;

	private Realm realmA;
	private Realm realmB;

	@BeforeEach
	void setUp() {
		realmA = realmService.create("acme", "Acme Corp");
		realmB = realmService.create("globex", "Globex Corp");
	}

	@AfterEach
	void tearDown() {
		jwkKeyRepository.deleteAll();
		realmService.findAll().stream()
				.filter(realm -> !realm.isMaster())
				.forEach(realm -> realmService.delete(realm.id()));
	}

	@Test
	void lazilyInitializesActiveKeyAndPersistsEncryptedPrivateMaterial() {
		JwkKey firstCall = jwkKeyService.getOrCreateActiveKey(realmA.id());
		JwkKey secondCall = jwkKeyService.getOrCreateActiveKey(realmA.id());

		assertThat(firstCall.id()).isNotNull();
		assertThat(secondCall).isEqualTo(firstCall);
		assertThat(firstCall.active()).isTrue();
		assertThat(firstCall.rotatedAt()).isNull();
		assertThat(firstCall.encryptedPrivateJwk()).startsWith("v1:");
		assertThat(firstCall.encryptedPrivateJwk()).doesNotContain("\"d\"");
		assertThat(firstCall.publicJwk()).doesNotContain("\"d\"");
		assertThat(firstCall.toString()).doesNotContain(firstCall.encryptedPrivateJwk()).contains("[REDACTED]");
	}

	@Test
	void rotationDeactivatesOldKeyWhileKeepingItVerifiableInPublicJwks() throws Exception {
		RSAKey initialSigningKey = jwkKeyService.getActiveSigningJwk(realmA.id());
		SignedJWT jwtSignedWithOldKey = signJwt(initialSigningKey, "https://warden.test/realms/acme");

		JwkKey rotatedKey = jwkKeyService.rotateKey(realmA.id());
		assertThat(rotatedKey.active()).isTrue();
		assertThat(rotatedKey.kid()).isNotEqualTo(initialSigningKey.getKeyID());

		List<JwkKey> allKeys = jwkKeyService.findAllByRealm(realmA.id());
		assertThat(allKeys).hasSize(2);
		assertThat(allKeys).filteredOn(JwkKey::active).extracting(JwkKey::kid).containsExactly(rotatedKey.kid());
		assertThat(allKeys).filteredOn(k -> !k.active()).singleElement().satisfies(oldKey -> {
			assertThat(oldKey.kid()).isEqualTo(initialSigningKey.getKeyID());
			assertThat(oldKey.rotatedAt()).isNotNull();
		});

		JWKSet publicJwkSet = jwkKeyService.getPublicJwkSet(realmA.id());
		assertThat(publicJwkSet.getKeys()).hasSize(2);
		assertThat(publicJwkSet.getKeys()).allSatisfy(jwk -> assertThat(jwk.isPrivate()).isFalse());

		RSAKey oldPublicKey = (RSAKey) publicJwkSet.getKeyByKeyId(initialSigningKey.getKeyID());
		assertThat(oldPublicKey).isNotNull();
		assertThat(jwtSignedWithOldKey.verify(new RSASSAVerifier(oldPublicKey))).isTrue();

		RSAKey newSigningKey = jwkKeyService.getActiveSigningJwk(realmA.id());
		assertThat(newSigningKey.getKeyID()).isEqualTo(rotatedKey.kid());
		SignedJWT jwtSignedWithNewKey = signJwt(newSigningKey, "https://warden.test/realms/acme");
		RSAKey newPublicKey = (RSAKey) publicJwkSet.getKeyByKeyId(rotatedKey.kid());
		assertThat(newPublicKey).isNotNull();
		assertThat(jwtSignedWithNewKey.verify(new RSASSAVerifier(newPublicKey))).isTrue();
	}

	@Test
	void jwkSourceResolvesStrictlyFromCurrentRealmContextAndIsolatesRealms() throws Exception {
		JwkKey realmAInitial = jwkKeyService.generateKey(realmA.id());
		JwkKey realmARotated = jwkKeyService.rotateKey(realmA.id());
		JwkKey realmBKey = jwkKeyService.generateKey(realmB.id());

		JWKSelector signingSelector = new JWKSelector(new JWKMatcher.Builder()
				.keyUse(KeyUse.SIGNATURE)
				.privateOnly(true)
				.build());
		JWKSelector publicSelector = new JWKSelector(new JWKMatcher.Builder().build());

		List<JWK> realmASigningJwks = RealmContext.callWith(realmA, () -> jwkSource.get(signingSelector, null));
		assertThat(realmASigningJwks).hasSize(1);
		assertThat(realmASigningJwks.getFirst().getKeyID()).isEqualTo(realmARotated.kid());
		assertThat(realmASigningJwks.getFirst().isPrivate()).isTrue();

		List<JWK> realmAPublicJwks = RealmContext.callWith(realmA, () -> jwkSource.get(publicSelector, null));
		assertThat(realmAPublicJwks).hasSize(2);
		assertThat(realmAPublicJwks).allSatisfy(jwk -> assertThat(jwk.isPrivate()).isFalse());
		assertThat(realmAPublicJwks.stream().map(JWK::getKeyID))
				.containsExactlyInAnyOrder(realmAInitial.kid(), realmARotated.kid())
				.doesNotContain(realmBKey.kid());

		List<JWK> realmBSigningJwks = RealmContext.callWith(realmB, () -> jwkSource.get(signingSelector, null));
		assertThat(realmBSigningJwks).hasSize(1);
		assertThat(realmBSigningJwks.getFirst().getKeyID()).isEqualTo(realmBKey.kid());

		List<JWK> realmBPublicJwks = RealmContext.callWith(realmB, () -> jwkSource.get(publicSelector, null));
		assertThat(realmBPublicJwks).hasSize(1);
		assertThat(realmBPublicJwks.getFirst().getKeyID()).isEqualTo(realmBKey.kid());

		JWKSelector realmAKidInRealmB = new JWKSelector(new JWKMatcher.Builder().keyID(realmARotated.kid()).build());
		List<JWK> crossRealmLookup = RealmContext.callWith(realmB, () -> jwkSource.get(realmAKidInRealmB, null));
		assertThat(crossRealmLookup).isEmpty();
	}

	@Test
	void jwkSourceFailsWhenNoRealmContextIsBound() {
		JWKSelector selector = new JWKSelector(new JWKMatcher.Builder().build());

		assertThatThrownBy(() -> jwkSource.get(selector, null))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("No realm bound");
	}

	private static SignedJWT signJwt(RSAKey signingKey, String issuer) throws Exception {
		JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
				.keyID(signingKey.getKeyID())
				.build();
		JWTClaimsSet claims = new JWTClaimsSet.Builder()
				.issuer(issuer)
				.subject("alice")
				.build();
		SignedJWT signedJWT = new SignedJWT(header, claims);
		signedJWT.sign(new RSASSASigner(signingKey));
		return signedJWT;
	}

}
