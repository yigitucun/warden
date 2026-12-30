package com.yigitucun.warden.jwk.infrastructure;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.UUID;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.SecurityContext;
import com.yigitucun.warden.jwk.application.Ed25519JcaSupport;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class WardenJwtEncoderMetricsTest {

	@Test
	void recordsTokenSignedTimerTaggedByAlgorithmForRs256Es256AndEdDsa() throws Exception {
		RSAKey rsaKey = generateRsaKey();
		ECKey ecKey = generateEcKey();
		OctetKeyPair edKey = Ed25519JcaSupport.generateOctetKeyPair(UUID.randomUUID().toString());

		JwkKeyService jwkKeyService = mock(JwkKeyService.class);
		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		WardenJwtEncoder encoder = new WardenJwtEncoder(
				new ImmutableJWKSet<SecurityContext>(new JWKSet(java.util.List.of(rsaKey, ecKey))),
				jwkKeyService,
				registry
		);

		Realm realm = mock(Realm.class);
		UUID realmId = UUID.randomUUID();
		when(realm.id()).thenReturn(realmId);
		JwtClaimsSet claims = JwtClaimsSet.builder()
				.issuer("https://auth.example.com/realms/acme")
				.subject("alice")
				.issuedAt(Instant.now())
				.expiresAt(Instant.now().plusSeconds(300))
				.build();

		RealmContext.callWith(realm, () -> {
			when(jwkKeyService.getActiveSigningJwk(realmId)).thenReturn(rsaKey);
			Jwt rsJwt = encoder.encode(JwtEncoderParameters.from(claims));
			assertThat(String.valueOf(rsJwt.getHeaders().get("alg"))).isEqualTo("RS256");

			when(jwkKeyService.getActiveSigningJwk(realmId)).thenReturn(ecKey);
			Jwt esJwt = encoder.encode(JwtEncoderParameters.from(claims));
			assertThat(String.valueOf(esJwt.getHeaders().get("alg"))).isEqualTo("ES256");

			when(jwkKeyService.getActiveSigningJwk(realmId)).thenReturn(edKey);
			Jwt edJwt = encoder.encode(JwtEncoderParameters.from(claims));
			assertThat(String.valueOf(edJwt.getHeaders().get("alg"))).isEqualTo("EdDSA");
			return null;
		});

		assertThat(registry.get(WardenJwtEncoder.METRIC_TOKEN_SIGNED).tag("alg", "RS256").timer().count())
				.isEqualTo(1L);
		assertThat(registry.get(WardenJwtEncoder.METRIC_TOKEN_SIGNED).tag("alg", "ES256").timer().count())
				.isEqualTo(1L);
		assertThat(registry.get(WardenJwtEncoder.METRIC_TOKEN_SIGNED).tag("alg", "EdDSA").timer().count())
				.isEqualTo(1L);
		registry.find(WardenJwtEncoder.METRIC_TOKEN_SIGNED).timers().forEach(timer ->
				assertThat(timer.getId().getTags())
						.extracting(tag -> tag.getKey())
						.containsExactly("alg")
		);
	}

	private static RSAKey generateRsaKey() throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(2048);
		KeyPair kp = generator.generateKeyPair();
		return new RSAKey.Builder((RSAPublicKey) kp.getPublic())
				.privateKey((RSAPrivateKey) kp.getPrivate())
				.keyUse(KeyUse.SIGNATURE)
				.algorithm(JWSAlgorithm.RS256)
				.keyID(UUID.randomUUID().toString())
				.build();
	}

	private static ECKey generateEcKey() throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp256r1"));
		KeyPair kp = generator.generateKeyPair();
		return new ECKey.Builder(Curve.P_256, (ECPublicKey) kp.getPublic())
				.privateKey((ECPrivateKey) kp.getPrivate())
				.keyUse(KeyUse.SIGNATURE)
				.algorithm(JWSAlgorithm.ES256)
				.keyID(UUID.randomUUID().toString())
				.build();
	}

}
