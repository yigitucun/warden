package com.yigitucun.warden.jwk.application;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.InvalidAlgorithmParameterException;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.Supplier;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.RSAKey;
import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.jwk.domain.JwkKey;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.binder.cache.CaffeineCacheMetrics;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class JwkKeyService {

	public static final String CACHE_METRIC_PUBLIC_SET = "warden.jwk.public_set";
	public static final String CACHE_METRIC_ACTIVE_SIGNING = "warden.jwk.active_signing";

	private static final String RSA_ALGORITHM = "RSA";
	private static final int RSA_KEY_SIZE = 2048;
	private static final long CACHE_MAX_SIZE = 500;
	private static final Duration CACHE_TTL = Duration.ofMinutes(5);
	private static final String CACHE_NAME = CacheInvalidationService.CACHE_JWK;
	private static final String JWK_LOCK_PREFIX = "warden:jwk:";

	private final JwkKeyRepository jwkKeyRepository;
	private final KeyEncryptionService keyEncryptionService;
	private final @Nullable JdbcClient jdbcClient;
	private final Clock clock;
	private final CacheInvalidationService cacheInvalidationService;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;
	private final AtomicLong cacheVersion = new AtomicLong();
	private final Cache<UUID, JWKSet> publicJwkSetCache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.recordStats()
			.build();
	private final Cache<UUID, JWK> activeSigningJwkCache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.recordStats()
			.build();

	@Autowired
	public JwkKeyService(
			JwkKeyRepository jwkKeyRepository,
			KeyEncryptionService keyEncryptionService,
			@Nullable JdbcClient jdbcClient,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager,
			ObjectProvider<MeterRegistry> meterRegistryProvider
	) {
		this(
				jwkKeyRepository,
				keyEncryptionService,
				jdbcClient,
				Clock.systemUTC(),
				cacheInvalidationService,
				transactionManager,
				meterRegistryProvider != null ? meterRegistryProvider.getIfAvailable() : null
		);
	}

	public JwkKeyService(
			JwkKeyRepository jwkKeyRepository,
			KeyEncryptionService keyEncryptionService,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager,
			ObjectProvider<MeterRegistry> meterRegistryProvider
	) {
		this(
				jwkKeyRepository,
				keyEncryptionService,
				null,
				cacheInvalidationService,
				transactionManager,
				meterRegistryProvider
		);
	}

	public JwkKeyService(
			JwkKeyRepository jwkKeyRepository,
			KeyEncryptionService keyEncryptionService,
			CacheInvalidationService cacheInvalidationService
	) {
		this(jwkKeyRepository, keyEncryptionService, null, Clock.systemUTC(), cacheInvalidationService, null, null);
	}

	public JwkKeyService(JwkKeyRepository jwkKeyRepository, KeyEncryptionService keyEncryptionService) {
		this(jwkKeyRepository, keyEncryptionService, null, Clock.systemUTC(), CacheInvalidationService.noop(), null, null);
	}

	JwkKeyService(JwkKeyRepository jwkKeyRepository, KeyEncryptionService keyEncryptionService, Clock clock) {
		this(jwkKeyRepository, keyEncryptionService, null, clock, CacheInvalidationService.noop(), null, null);
	}

	JwkKeyService(
			JwkKeyRepository jwkKeyRepository,
			KeyEncryptionService keyEncryptionService,
			Clock clock,
			CacheInvalidationService cacheInvalidationService
	) {
		this(jwkKeyRepository, keyEncryptionService, null, clock, cacheInvalidationService, null, null);
	}

	JwkKeyService(
			JwkKeyRepository jwkKeyRepository,
			KeyEncryptionService keyEncryptionService,
			Clock clock,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(jwkKeyRepository, keyEncryptionService, null, clock, cacheInvalidationService, transactionManager, null);
	}

	JwkKeyService(
			JwkKeyRepository jwkKeyRepository,
			KeyEncryptionService keyEncryptionService,
			Clock clock,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager,
			@Nullable MeterRegistry meterRegistry
	) {
		this(jwkKeyRepository, keyEncryptionService, null, clock, cacheInvalidationService, transactionManager, meterRegistry);
	}

	JwkKeyService(
			JwkKeyRepository jwkKeyRepository,
			KeyEncryptionService keyEncryptionService,
			@Nullable JdbcClient jdbcClient,
			Clock clock,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager,
			@Nullable MeterRegistry meterRegistry
	) {
		this.jwkKeyRepository = jwkKeyRepository;
		this.keyEncryptionService = keyEncryptionService;
		this.jdbcClient = jdbcClient;
		this.clock = clock;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
		this.cacheInvalidationService.register(CACHE_NAME, this::handleRemoteInvalidation);
		if (meterRegistry != null) {
			CaffeineCacheMetrics.monitor(meterRegistry, this.publicJwkSetCache, CACHE_METRIC_PUBLIC_SET);
			CaffeineCacheMetrics.monitor(meterRegistry, this.activeSigningJwkCache, CACHE_METRIC_ACTIVE_SIGNING);
		}
	}

	public JwkKey generateKey(UUID realmId) {
		return generateKey(realmId, JwkKey.ALGORITHM_RS256);
	}

	public JwkKey generateKey(UUID realmId, String algorithm) {
		requireRealmId(realmId);
		String normalizedAlgorithm = JwkKey.normalizeAlgorithm(algorithm);
		// Generate keypair and encrypt private JWK strictly outside any DB transaction.
		JwkKey prepared = prepareNewKey(realmId, normalizedAlgorithm, now());
		return executeWrite(() -> {
			acquireRealmAdvisoryLock(realmId);
			JwkKey saved = jwkKeyRepository.save(prepared);
			evictRealm(realmId);
			return saved;
		});
	}

	public JwkKey getOrCreateActiveKey(UUID realmId) {
		requireRealmId(realmId);
		Optional<JwkKey> existing = CacheInvalidationService.isInWriteTransaction()
				? jwkKeyRepository.findFirstByRealmIdAndActiveTrueOrderByCreatedAtDesc(realmId)
				: executeRead(() -> jwkKeyRepository.findFirstByRealmIdAndActiveTrueOrderByCreatedAtDesc(realmId));
		if (existing.isPresent()) {
			return existing.get();
		}
		// Generate keypair outside DB transaction, then double-check under realm advisory lock.
		JwkKey prepared = prepareNewKey(realmId, JwkKey.ALGORITHM_RS256, now());
		return executeWrite(() -> {
			acquireRealmAdvisoryLock(realmId);
			Optional<JwkKey> winner = jwkKeyRepository.findFirstByRealmIdAndActiveTrueOrderByCreatedAtDesc(realmId);
			if (winner.isPresent()) {
				return winner.get();
			}
			JwkKey saved = jwkKeyRepository.save(prepared);
			evictRealm(realmId);
			return saved;
		});
	}

	public JWK getActiveSigningJwk(UUID realmId) {
		requireRealmId(realmId);
		if (!CacheInvalidationService.isInWriteTransaction()) {
			JWK cached = this.activeSigningJwkCache.getIfPresent(realmId);
			if (cached != null) {
				return cached;
			}
		}
		long version = this.cacheVersion.get();
		Optional<JwkKey> existing = CacheInvalidationService.isInWriteTransaction()
				? jwkKeyRepository.findFirstByRealmIdAndActiveTrueOrderByCreatedAtDesc(realmId)
				: executeRead(() -> jwkKeyRepository.findFirstByRealmIdAndActiveTrueOrderByCreatedAtDesc(realmId));
		JwkKey activeKey;
		if (existing.isPresent()) {
			activeKey = existing.get();
		}
		else {
			activeKey = getOrCreateActiveKey(realmId);
			version = this.cacheVersion.get();
		}
		JWK parsed = decryptAndParseSigningJwk(activeKey);
		if (!CacheInvalidationService.isInWriteTransaction() && this.cacheVersion.get() == version) {
			this.activeSigningJwkCache.put(realmId, parsed);
		}
		return parsed;
	}

	public JwkKey rotateKey(UUID realmId) {
		return rotateKey(realmId, JwkKey.ALGORITHM_RS256);
	}

	public JwkKey rotateKey(UUID realmId, String algorithm) {
		return rotateKey(realmId, algorithm, null);
	}

	public JwkKey rotateKey(UUID realmId, String algorithm, @Nullable Consumer<JwkKey> postRotateAction) {
		requireRealmId(realmId);
		String normalizedAlgorithm = JwkKey.normalizeAlgorithm(algorithm);
		Instant rotatedAt = now();
		// Generate keypair and encrypt private JWK strictly outside any DB transaction.
		JwkKey prepared = prepareNewKey(realmId, normalizedAlgorithm, rotatedAt);
		return executeWrite(() -> {
			acquireRealmAdvisoryLock(realmId);
			List<JwkKey> activeKeys = jwkKeyRepository.findAllByRealmIdAndActiveTrue(realmId);
			for (JwkKey activeKey : activeKeys) {
				jwkKeyRepository.save(activeKey.deactivate(rotatedAt));
			}
			JwkKey rotated = jwkKeyRepository.save(prepared);
			if (postRotateAction != null) {
				postRotateAction.accept(rotated);
			}
			evictRealm(realmId);
			return rotated;
		});
	}

	public JwkKey revokeKey(UUID realmId, UUID keyId) {
		requireRealmId(realmId);
		requireId(keyId);
		return executeWrite(() -> {
			acquireRealmAdvisoryLock(realmId);
			JwkKey existing = jwkKeyRepository.findByRealmIdAndId(realmId, keyId)
					.orElseThrow(() -> new JwkKeyNotFoundException("JWK key not found: " + keyId));
			if (existing.isRevoked()) {
				return existing;
			}
			JwkKey revoked = jwkKeyRepository.save(existing.revoke(now()));
			evictRealm(realmId);
			return revoked;
		});
	}

	public Optional<JwkKey> findById(UUID realmId, UUID keyId) {
		requireRealmId(realmId);
		if (keyId == null) {
			return Optional.empty();
		}
		return executeRead(() -> jwkKeyRepository.findByRealmIdAndId(realmId, keyId));
	}

	public JWKSet getPublicJwkSet(UUID realmId) {
		requireRealmId(realmId);
		if (CacheInvalidationService.isInWriteTransaction()) {
			List<JWK> publicJwks = jwkKeyRepository.findAllByRealmIdOrderByCreatedAtDesc(realmId).stream()
					.filter(key -> !key.isRevoked())
					.map(this::parsePublicJwk)
					.toList();
			return new JWKSet(publicJwks);
		}
		JWKSet cached = this.publicJwkSetCache.getIfPresent(realmId);
		if (cached != null) {
			return cached;
		}
		long version = this.cacheVersion.get();
		List<JwkKey> keys = executeRead(() -> jwkKeyRepository.findAllByRealmIdOrderByCreatedAtDesc(realmId));
		List<JWK> publicJwks = keys.stream()
				.filter(key -> !key.isRevoked())
				.map(this::parsePublicJwk)
				.toList();
		JWKSet jwkSet = new JWKSet(publicJwks);
		if (!publicJwks.isEmpty() && this.cacheVersion.get() == version) {
			this.publicJwkSetCache.put(realmId, jwkSet);
		}
		return jwkSet;
	}

	public List<JwkKey> findAllByRealm(UUID realmId) {
		requireRealmId(realmId);
		return executeRead(() -> jwkKeyRepository.findAllByRealmIdOrderByCreatedAtDesc(realmId));
	}

	public void clearCache() {
		this.cacheVersion.incrementAndGet();
		this.publicJwkSetCache.invalidateAll();
		this.activeSigningJwkCache.invalidateAll();
	}

	private void evictRealm(UUID realmId) {
		this.cacheInvalidationService.publish(CACHE_NAME, realmId.toString());
		CacheInvalidationService.runAfterCommit(() -> {
			this.cacheVersion.incrementAndGet();
			this.publicJwkSetCache.invalidate(realmId);
			this.activeSigningJwkCache.invalidate(realmId);
		});
	}

	private void handleRemoteInvalidation(String key) {
		if (CacheInvalidationPayload.WILDCARD.equals(key)) {
			clearCache();
			return;
		}
		try {
			UUID realmId = UUID.fromString(key);
			this.cacheVersion.incrementAndGet();
			this.publicJwkSetCache.invalidate(realmId);
			this.activeSigningJwkCache.invalidate(realmId);
		}
		catch (IllegalArgumentException ignored) {
		}
	}

	private JwkKey prepareNewKey(UUID realmId, String algorithm, Instant createdAt) {
		JWK jwk = generateJwk(algorithm);
		String publicJwkJson = jwk.toPublicJWK().toJSONString();
		String encryptedPrivateJwk = keyEncryptionService.encrypt(
				jwk.toJSONString(),
				EncryptionContext.jwkPrivateKey(realmId)
		);
		return JwkKey.create(
				realmId,
				jwk.getKeyID(),
				algorithm,
				publicJwkJson,
				encryptedPrivateJwk,
				createdAt
		);
	}

	private JWK decryptAndParseSigningJwk(JwkKey activeKey) {
		String decryptedJwkJson = keyEncryptionService.decrypt(
				activeKey.encryptedPrivateJwk(),
				EncryptionContext.jwkPrivateKey(activeKey.realmId())
		);
		try {
			return JWK.parse(decryptedJwkJson);
		}
		catch (ParseException ex) {
			throw new IllegalStateException("Failed to parse stored signing JWK for kid: " + activeKey.kid(), ex);
		}
	}

	private void acquireRealmAdvisoryLock(UUID realmId) {
		if (this.jdbcClient != null) {
			this.jdbcClient.sql("SELECT pg_advisory_xact_lock(hashtextextended(:lockKey, 0))")
					.param("lockKey", JWK_LOCK_PREFIX + realmId)
					.query((rs, rowNum) -> Boolean.TRUE)
					.optional();
		}
	}

	private <T> T executeRead(Supplier<T> action) {
		return this.readTx.execute(status -> action.get());
	}

	private <T> T executeWrite(Supplier<T> action) {
		return this.writeTx.execute(status -> action.get());
	}

	private static TransactionOperations createReadTx(PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		TransactionTemplate template = new TransactionTemplate(transactionManager);
		template.setReadOnly(true);
		return template;
	}

	private static TransactionOperations createWriteTx(PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		return new TransactionTemplate(transactionManager);
	}

	private JWK parsePublicJwk(JwkKey jwkKey) {
		try {
			return JWK.parse(jwkKey.publicJwk()).toPublicJWK();
		}
		catch (ParseException ex) {
			throw new IllegalStateException("Failed to parse stored public JWK for kid: " + jwkKey.kid(), ex);
		}
	}

	private static JWK generateJwk(String algorithm) {
		return switch (algorithm) {
			case JwkKey.ALGORITHM_RS256 -> generateRsaJwk();
			case JwkKey.ALGORITHM_ES256 -> generateEs256Jwk();
			case JwkKey.ALGORITHM_EDDSA -> generateEdDsaJwk();
			default -> throw new IllegalArgumentException("Unsupported JWK signing algorithm: " + algorithm);
		};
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

	private static ECKey generateEs256Jwk() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
			generator.initialize(new ECGenParameterSpec("secp256r1"));
			KeyPair keyPair = generator.generateKeyPair();
			return new ECKey.Builder(Curve.P_256, (ECPublicKey) keyPair.getPublic())
					.privateKey((ECPrivateKey) keyPair.getPrivate())
					.keyUse(KeyUse.SIGNATURE)
					.algorithm(JWSAlgorithm.ES256)
					.keyID(UUID.randomUUID().toString())
					.build();
		}
		catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException ex) {
			throw new IllegalStateException("EC P-256 key pair generator is not available", ex);
		}
	}

	private static OctetKeyPair generateEdDsaJwk() {
		return Ed25519JcaSupport.generateOctetKeyPair(UUID.randomUUID().toString());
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
