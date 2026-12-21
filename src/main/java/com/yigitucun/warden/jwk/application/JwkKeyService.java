package com.yigitucun.warden.jwk.application;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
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
	private static final long CACHE_MAX_SIZE = 500;
	private static final Duration CACHE_TTL = Duration.ofMinutes(5);
	private static final String CACHE_NAME = "jwk";

	private final JwkKeyRepository jwkKeyRepository;
	private final KeyEncryptionService keyEncryptionService;
	private final Clock clock;
	private final CacheInvalidationService cacheInvalidationService;
	private final Cache<UUID, JWKSet> publicJwkSetCache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.build();
	private final Cache<UUID, RSAKey> activeSigningJwkCache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.build();

	@Autowired
	public JwkKeyService(
			JwkKeyRepository jwkKeyRepository,
			KeyEncryptionService keyEncryptionService,
			CacheInvalidationService cacheInvalidationService
	) {
		this(jwkKeyRepository, keyEncryptionService, Clock.systemUTC(), cacheInvalidationService);
	}

	public JwkKeyService(JwkKeyRepository jwkKeyRepository, KeyEncryptionService keyEncryptionService) {
		this(jwkKeyRepository, keyEncryptionService, Clock.systemUTC(), CacheInvalidationService.noop());
	}

	JwkKeyService(JwkKeyRepository jwkKeyRepository, KeyEncryptionService keyEncryptionService, Clock clock) {
		this(jwkKeyRepository, keyEncryptionService, clock, CacheInvalidationService.noop());
	}

	JwkKeyService(
			JwkKeyRepository jwkKeyRepository,
			KeyEncryptionService keyEncryptionService,
			Clock clock,
			CacheInvalidationService cacheInvalidationService
	) {
		this.jwkKeyRepository = jwkKeyRepository;
		this.keyEncryptionService = keyEncryptionService;
		this.clock = clock;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.cacheInvalidationService.register(CACHE_NAME, this::handleRemoteInvalidation);
	}

	@Transactional
	public JwkKey generateKey(UUID realmId) {
		requireRealmId(realmId);
		RSAKey rsaKey = generateRsaJwk();
		String publicJwkJson = rsaKey.toPublicJWK().toJSONString();
		String encryptedPrivateJwk = keyEncryptionService.encrypt(rsaKey.toJSONString());

		JwkKey saved = jwkKeyRepository.save(JwkKey.create(
				realmId,
				rsaKey.getKeyID(),
				JwkKey.ALGORITHM_RS256,
				publicJwkJson,
				encryptedPrivateJwk,
				now()
		));
		evictRealm(realmId);
		return saved;
	}

	@Transactional
	public JwkKey getOrCreateActiveKey(UUID realmId) {
		requireRealmId(realmId);
		return jwkKeyRepository.findFirstByRealmIdAndActiveTrueOrderByCreatedAtDesc(realmId)
				.orElseGet(() -> generateKey(realmId));
	}

	@Transactional
	public RSAKey getActiveSigningJwk(UUID realmId) {
		requireRealmId(realmId);
		RSAKey cached = this.activeSigningJwkCache.getIfPresent(realmId);
		if (cached != null) {
			return cached;
		}
		JwkKey activeKey = getOrCreateActiveKey(realmId);
		String decryptedJwkJson = keyEncryptionService.decrypt(activeKey.encryptedPrivateJwk());
		try {
			RSAKey parsed = RSAKey.parse(decryptedJwkJson);
			this.activeSigningJwkCache.put(realmId, parsed);
			return parsed;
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
		JwkKey rotated = generateKey(realmId);
		return rotated;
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
		JwkKey revoked = jwkKeyRepository.save(existing.revoke(now()));
		evictRealm(realmId);
		return revoked;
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
		JWKSet cached = this.publicJwkSetCache.getIfPresent(realmId);
		if (cached != null) {
			return cached;
		}
		List<JWK> publicJwks = jwkKeyRepository.findAllByRealmIdOrderByCreatedAtDesc(realmId).stream()
				.filter(key -> !key.isRevoked())
				.map(this::parsePublicJwk)
				.toList();
		JWKSet jwkSet = new JWKSet(publicJwks);
		if (!publicJwks.isEmpty()) {
			this.publicJwkSetCache.put(realmId, jwkSet);
		}
		return jwkSet;
	}

	public List<JwkKey> findAllByRealm(UUID realmId) {
		requireRealmId(realmId);
		return jwkKeyRepository.findAllByRealmIdOrderByCreatedAtDesc(realmId);
	}

	public void clearCache() {
		this.publicJwkSetCache.invalidateAll();
		this.activeSigningJwkCache.invalidateAll();
	}

	private void evictRealm(UUID realmId) {
		this.publicJwkSetCache.invalidate(realmId);
		this.activeSigningJwkCache.invalidate(realmId);
		this.cacheInvalidationService.publish(CACHE_NAME, realmId.toString());
	}

	private void handleRemoteInvalidation(String key) {
		if (CacheInvalidationPayload.WILDCARD.equals(key)) {
			clearCache();
			return;
		}
		try {
			UUID realmId = UUID.fromString(key);
			this.publicJwkSetCache.invalidate(realmId);
			this.activeSigningJwkCache.invalidate(realmId);
		}
		catch (IllegalArgumentException ignored) {
		}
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
