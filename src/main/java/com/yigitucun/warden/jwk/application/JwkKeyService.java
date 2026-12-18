package com.yigitucun.warden.jwk.application;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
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
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class JwkKeyService {

	private static final String RSA_ALGORITHM = "RSA";
	private static final int RSA_KEY_SIZE = 2048;

	private final JwkKeyRepository jwkKeyRepository;
	private final KeyEncryptionService keyEncryptionService;
	private final Clock clock;

	@Autowired
	public JwkKeyService(JwkKeyRepository jwkKeyRepository, KeyEncryptionService keyEncryptionService) {
		this(jwkKeyRepository, keyEncryptionService, Clock.systemUTC());
	}

	JwkKeyService(JwkKeyRepository jwkKeyRepository, KeyEncryptionService keyEncryptionService, Clock clock) {
		this.jwkKeyRepository = jwkKeyRepository;
		this.keyEncryptionService = keyEncryptionService;
		this.clock = clock;
	}

	@Transactional
	public JwkKey generateKey(UUID realmId) {
		requireRealmId(realmId);
		RSAKey rsaKey = generateRsaJwk();
		String publicJwkJson = rsaKey.toPublicJWK().toJSONString();
		String encryptedPrivateJwk = keyEncryptionService.encrypt(rsaKey.toJSONString());

		return jwkKeyRepository.save(JwkKey.create(
				realmId,
				rsaKey.getKeyID(),
				JwkKey.ALGORITHM_RS256,
				publicJwkJson,
				encryptedPrivateJwk,
				now()
		));
	}

	@Transactional
	public JwkKey getOrCreateActiveKey(UUID realmId) {
		requireRealmId(realmId);
		return jwkKeyRepository.findFirstByRealmIdAndActiveTrueOrderByCreatedAtDesc(realmId)
				.orElseGet(() -> generateKey(realmId));
	}

	@Transactional
	public RSAKey getActiveSigningJwk(UUID realmId) {
		JwkKey activeKey = getOrCreateActiveKey(realmId);
		String decryptedJwkJson = keyEncryptionService.decrypt(activeKey.encryptedPrivateJwk());
		try {
			return RSAKey.parse(decryptedJwkJson);
		}
		catch (ParseException ex) {
			throw new IllegalStateException("Failed to parse stored signing JWK for kid: " + activeKey.kid(), ex);
		}
	}

	@Transactional
	public JwkKey rotateKey(UUID realmId) {
		requireRealmId(realmId);
		Instant rotatedAt = now();
		List<JwkKey> activeKeys = jwkKeyRepository.findAllByRealmIdAndActiveTrue(realmId);
		for (JwkKey activeKey : activeKeys) {
			jwkKeyRepository.save(activeKey.deactivate(rotatedAt));
		}
		return generateKey(realmId);
	}

	@Transactional
	public JwkKey revokeKey(UUID realmId, UUID keyId) {
		requireRealmId(realmId);
		requireId(keyId);
		JwkKey existing = jwkKeyRepository.findByRealmIdAndId(realmId, keyId)
				.orElseThrow(() -> new JwkKeyNotFoundException("JWK key not found: " + keyId));
		if (existing.isRevoked()) {
			return existing;
		}
		return jwkKeyRepository.save(existing.revoke(now()));
	}

	public Optional<JwkKey> findById(UUID realmId, UUID keyId) {
		requireRealmId(realmId);
		if (keyId == null) {
			return Optional.empty();
		}
		return jwkKeyRepository.findByRealmIdAndId(realmId, keyId);
	}

	public JWKSet getPublicJwkSet(UUID realmId) {
		requireRealmId(realmId);
		List<JWK> publicJwks = jwkKeyRepository.findAllByRealmIdOrderByCreatedAtDesc(realmId).stream()
				.filter(key -> !key.isRevoked())
				.map(this::parsePublicJwk)
				.toList();
		return new JWKSet(publicJwks);
	}

	public List<JwkKey> findAllByRealm(UUID realmId) {
		requireRealmId(realmId);
		return jwkKeyRepository.findAllByRealmIdOrderByCreatedAtDesc(realmId);
	}

	private JWK parsePublicJwk(JwkKey jwkKey) {
		try {
			return JWK.parse(jwkKey.publicJwk()).toPublicJWK();
		}
		catch (ParseException ex) {
			throw new IllegalStateException("Failed to parse stored public JWK for kid: " + jwkKey.kid(), ex);
		}
	}

	private static RSAKey generateRsaJwk() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance(RSA_ALGORITHM);
			generator.initialize(RSA_KEY_SIZE);
			KeyPair keyPair = generator.generateKeyPair();
			return new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
					.privateKey((RSAPrivateKey) keyPair.getPrivate())
					.keyUse(KeyUse.SIGNATURE)
					.algorithm(JWSAlgorithm.RS256)
					.keyID(UUID.randomUUID().toString())
					.build();
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("RSA key pair generator is not available", ex);
		}
	}

	private Instant now() {
		return Instant.now(clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static void requireRealmId(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
	}

	private static void requireId(UUID keyId) {
		if (keyId == null) {
			throw new IllegalArgumentException("JWK key ID must not be null");
		}
	}

}
