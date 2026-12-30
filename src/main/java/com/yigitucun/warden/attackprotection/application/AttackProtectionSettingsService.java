package com.yigitucun.warden.attackprotection.application;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.HibpAction;
import com.yigitucun.warden.attackprotection.domain.IpAllowListMatcher;
import com.yigitucun.warden.attackprotection.domain.IpThrottleMode;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstilePolicy;
import com.yigitucun.warden.attackprotection.infrastructure.RealmAttackProtectionRepository;
import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.jwk.application.EncryptionContext;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.realm.application.RealmCreatedEvent;
import com.yigitucun.warden.realm.application.RealmSecurityPolicyUpdatedEvent;
import com.yigitucun.warden.realm.application.RealmService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Cached settings service for per-realm Attack Protection configuration.
 *
 * <p>Uses programmatic {@link TransactionTemplate} strictly on cache misses and writes
 * (never {@code @Transactional} on read methods) so Caffeine cache hits check out zero
 * HikariCP connections. Parsed {@link IpAllowListMatcher} instances are compiled once
 * on cache load and invalidated on writes and PostgreSQL {@code LISTEN/NOTIFY} events.
 */
@Service
public class AttackProtectionSettingsService {

	private static final long CACHE_MAX_SIZE = 500;
	private static final Duration CACHE_TTL = Duration.ofMinutes(2);

	private final RealmAttackProtectionRepository repository;
	private final RealmService realmService;
	private final KeyEncryptionService keyEncryptionService;
	private final CacheInvalidationService cacheInvalidationService;
	private final Clock clock;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;
	private final AtomicLong cacheVersion = new AtomicLong();
	private final Cache<UUID, CachedSettings> cacheByRealmId = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.build();

	@Autowired
	public AttackProtectionSettingsService(
			RealmAttackProtectionRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(
				repository,
				realmService,
				keyEncryptionService,
				cacheInvalidationService,
				Clock.systemUTC(),
				transactionManager
		);
	}

	public AttackProtectionSettingsService(
			RealmAttackProtectionRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			CacheInvalidationService cacheInvalidationService
	) {
		this(
				repository,
				realmService,
				keyEncryptionService,
				cacheInvalidationService,
				Clock.systemUTC(),
				null
		);
	}

	AttackProtectionSettingsService(
			RealmAttackProtectionRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			CacheInvalidationService cacheInvalidationService,
			Clock clock,
			PlatformTransactionManager transactionManager
	) {
		this.repository = repository;
		this.realmService = realmService;
		this.keyEncryptionService = keyEncryptionService;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.clock = clock;
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
		this.cacheInvalidationService.register(
				CacheInvalidationService.CACHE_ATTACK_PROTECTION_SETTINGS,
				this::handleRemoteInvalidation
		);
	}

	public RealmAttackProtection getOrDefaults(UUID realmId) {
		return getCached(realmId).settings();
	}

	public CompiledAllowLists getAllowLists(UUID realmId) {
		return getCached(realmId).allowLists();
	}

	private CachedSettings getCached(UUID realmId) {
		requireRealmId(realmId);
		if (CacheInvalidationService.isInWriteTransaction()) {
			RealmAttackProtection loaded = this.repository.findByRealmId(realmId)
					.orElseGet(() -> RealmAttackProtection.defaults(realmId));
			return compile(loaded);
		}
		CachedSettings cached = this.cacheByRealmId.getIfPresent(realmId);
		if (cached != null) {
			return cached;
		}
		long version = this.cacheVersion.get();
		RealmAttackProtection resolved = executeRead(() -> this.repository.findByRealmId(realmId)
				.orElseGet(() -> RealmAttackProtection.defaults(realmId)));
		CachedSettings compiled = compile(resolved);
		if (this.cacheVersion.get() == version) {
			this.cacheByRealmId.put(realmId, compiled);
		}
		return compiled;
	}

	public RealmAttackProtection updateBruteForce(
			UUID realmId,
			boolean bruteForceEnabled,
			boolean bruteForceUseCustom,
			int maxFailedAttempts,
			int failureWindowSeconds,
			int lockoutDurationSeconds,
			String allowlist
	) {
		requireRealmId(realmId);
		String normalizedAllowlist = validateAndNormalizeAllowlist(allowlist);

		int effectiveMaxAttempts;
		int effectiveWindowSeconds;
		int effectiveLockoutSeconds;
		if (bruteForceUseCustom) {
			requireRange(maxFailedAttempts,
					RealmAttackProtection.MIN_MAX_FAILED_ATTEMPTS,
					RealmAttackProtection.MAX_MAX_FAILED_ATTEMPTS,
					"Max failed attempts");
			requireRange(failureWindowSeconds,
					RealmAttackProtection.MIN_FAILURE_WINDOW_SECONDS,
					RealmAttackProtection.MAX_FAILURE_WINDOW_SECONDS,
					"Failure window seconds");
			requireRange(lockoutDurationSeconds,
					RealmAttackProtection.MIN_LOCKOUT_DURATION_SECONDS,
					RealmAttackProtection.MAX_LOCKOUT_DURATION_SECONDS,
					"Lockout duration seconds");
			effectiveMaxAttempts = maxFailedAttempts;
			effectiveWindowSeconds = failureWindowSeconds;
			effectiveLockoutSeconds = lockoutDurationSeconds;
		}
		else {
			effectiveMaxAttempts = RealmAttackProtection.DEFAULT_MAX_FAILED_ATTEMPTS;
			effectiveWindowSeconds = RealmAttackProtection.DEFAULT_FAILURE_WINDOW_SECONDS;
			effectiveLockoutSeconds = RealmAttackProtection.DEFAULT_LOCKOUT_DURATION_SECONDS;
		}

		return executeWrite(() -> {
			this.realmService.getById(realmId);
			RealmAttackProtection existing = loadOrDefaults(realmId);
			RealmAttackProtection updated = existing.withBruteForce(
					bruteForceEnabled,
					bruteForceUseCustom,
					effectiveMaxAttempts,
					effectiveWindowSeconds,
					effectiveLockoutSeconds,
					normalizedAllowlist,
					now()
			);
			RealmAttackProtection saved = this.repository.save(updated);
			this.realmService.syncBruteForceFromAttackProtection(
					realmId,
					bruteForceEnabled,
					effectiveMaxAttempts,
					effectiveLockoutSeconds
			);
			evict(realmId);
			return saved;
		});
	}

	public RealmAttackProtection updateIpThrottling(
			UUID realmId,
			boolean ipThrottleEnabled,
			IpThrottleMode ipThrottleMode,
			boolean ipThrottleUseCustom,
			int ipDistinctUsernamesThreshold,
			int ipMaxFailedAttempts,
			int ipThrottleWindowSeconds,
			int ipBlockDurationSeconds,
			String allowlist
	) {
		requireRealmId(realmId);
		Objects.requireNonNull(ipThrottleMode, "IP throttle mode must not be null");
		String normalizedAllowlist = validateAndNormalizeAllowlist(allowlist);

		int effectiveDistinct;
		int effectiveMaxAttempts;
		int effectiveWindowSeconds;
		int effectiveBlockDurationSeconds;
		if (ipThrottleUseCustom) {
			requireRange(ipDistinctUsernamesThreshold,
					RealmAttackProtection.MIN_IP_DISTINCT_USERNAMES_THRESHOLD,
					RealmAttackProtection.MAX_IP_DISTINCT_USERNAMES_THRESHOLD,
					"Distinct usernames threshold");
			requireRange(ipMaxFailedAttempts,
					RealmAttackProtection.MIN_IP_MAX_FAILED_ATTEMPTS,
					RealmAttackProtection.MAX_IP_MAX_FAILED_ATTEMPTS,
					"Max failed attempts per IP");
			requireRange(ipThrottleWindowSeconds,
					RealmAttackProtection.MIN_IP_THROTTLE_WINDOW_SECONDS,
					RealmAttackProtection.MAX_IP_THROTTLE_WINDOW_SECONDS,
					"IP throttle window seconds");
			requireRange(ipBlockDurationSeconds,
					RealmAttackProtection.MIN_IP_BLOCK_DURATION_SECONDS,
					RealmAttackProtection.MAX_IP_BLOCK_DURATION_SECONDS,
					"IP block duration seconds");
			effectiveDistinct = ipDistinctUsernamesThreshold;
			effectiveMaxAttempts = ipMaxFailedAttempts;
			effectiveWindowSeconds = ipThrottleWindowSeconds;
			effectiveBlockDurationSeconds = ipBlockDurationSeconds;
		}
		else {
			effectiveDistinct = RealmAttackProtection.DEFAULT_IP_DISTINCT_USERNAMES_THRESHOLD;
			effectiveMaxAttempts = RealmAttackProtection.DEFAULT_IP_MAX_FAILED_ATTEMPTS;
			effectiveWindowSeconds = RealmAttackProtection.DEFAULT_IP_THROTTLE_WINDOW_SECONDS;
			effectiveBlockDurationSeconds = RealmAttackProtection.DEFAULT_IP_BLOCK_DURATION_SECONDS;
		}

		return executeWrite(() -> {
			this.realmService.getById(realmId);
			RealmAttackProtection existing = loadOrDefaults(realmId);
			RealmAttackProtection saved = this.repository.save(existing.withIpThrottling(
					ipThrottleEnabled,
					ipThrottleMode,
					ipThrottleUseCustom,
					effectiveDistinct,
					effectiveMaxAttempts,
					effectiveWindowSeconds,
					effectiveBlockDurationSeconds,
					normalizedAllowlist,
					now()
			));
			evict(realmId);
			return saved;
		});
	}

	public RealmAttackProtection updateHibp(
			UUID realmId,
			boolean hibpEnabled,
			HibpAction hibpAction,
			boolean hibpProtectSignup,
			boolean hibpProtectPasswordReset,
			boolean hibpProtectPasswordChange,
			int hibpTimeoutMs,
			boolean hibpFailOpen
	) {
		requireRealmId(realmId);
		Objects.requireNonNull(hibpAction, "HIBP action must not be null");
		requireRange(hibpTimeoutMs,
				RealmAttackProtection.MIN_HIBP_TIMEOUT_MS,
				RealmAttackProtection.MAX_HIBP_TIMEOUT_MS,
				"HIBP timeout (ms)");

		return executeWrite(() -> {
			this.realmService.getById(realmId);
			RealmAttackProtection existing = loadOrDefaults(realmId);
			RealmAttackProtection saved = this.repository.save(existing.withHibp(
					hibpEnabled,
					hibpAction,
					hibpProtectSignup,
					hibpProtectPasswordReset,
					hibpProtectPasswordChange,
					hibpTimeoutMs,
					hibpFailOpen,
					now()
			));
			evict(realmId);
			return saved;
		});
	}

	public RealmAttackProtection updateTurnstile(
			UUID realmId,
			boolean turnstileEnabled,
			String siteKey,
			String rawSecretKey,
			boolean clearSecret,
			String ipAllowlist,
			TurnstilePolicy loginPolicy,
			TurnstilePolicy signupPolicy,
			TurnstilePolicy passwordResetPolicy,
			int turnstileFailureThreshold,
			boolean failOpen
	) {
		RealmAttackProtection current = getOrDefaults(realmId);
		return updateBotDetection(
				realmId,
				turnstileEnabled,
				BotDetectionProvider.TURNSTILE,
				siteKey,
				rawSecretKey,
				clearSecret,
				ipAllowlist,
				loginPolicy,
				signupPolicy,
				passwordResetPolicy,
				turnstileFailureThreshold,
				failOpen,
				current.altchaDifficulty(),
				current.altchaChallengeTtlSeconds()
		);
	}

	public RealmAttackProtection updateBotDetection(
			UUID realmId,
			boolean enabled,
			BotDetectionProvider provider,
			String siteKey,
			String rawSecretKey,
			boolean clearSecret,
			String ipAllowlist,
			TurnstilePolicy loginPolicy,
			TurnstilePolicy signupPolicy,
			TurnstilePolicy passwordResetPolicy,
			int failureThreshold,
			boolean failOpen,
			int altchaDifficulty,
			int altchaChallengeTtlSeconds
	) {
		requireRealmId(realmId);
		BotDetectionProvider safeProvider = provider != null ? provider : BotDetectionProvider.TURNSTILE;
		Objects.requireNonNull(loginPolicy, "Bot detection login policy must not be null");
		Objects.requireNonNull(signupPolicy, "Bot detection signup policy must not be null");
		Objects.requireNonNull(passwordResetPolicy, "Bot detection password reset policy must not be null");
		String normalizedAllowlist = validateAndNormalizeAllowlist(ipAllowlist);
		String normalizedSiteKey = safeProvider.requiresRemoteKeys() ? trimToNull(siteKey) : null;
		if (normalizedSiteKey != null
				&& normalizedSiteKey.length() > RealmAttackProtection.MAX_TURNSTILE_SITE_KEY_LENGTH) {
			throw new IllegalArgumentException(
					"Site key must not exceed " + RealmAttackProtection.MAX_TURNSTILE_SITE_KEY_LENGTH + " characters");
		}
		requireRange(failureThreshold,
				RealmAttackProtection.MIN_TURNSTILE_FAILURE_THRESHOLD,
				RealmAttackProtection.MAX_TURNSTILE_FAILURE_THRESHOLD,
				"Bot detection failure threshold");
		requireRange(altchaDifficulty,
				RealmAttackProtection.MIN_ALTCHA_DIFFICULTY,
				RealmAttackProtection.MAX_ALTCHA_DIFFICULTY,
				"ALTCHA difficulty");
		requireRange(altchaChallengeTtlSeconds,
				RealmAttackProtection.MIN_ALTCHA_TTL_SECONDS,
				RealmAttackProtection.MAX_ALTCHA_TTL_SECONDS,
				"ALTCHA challenge TTL (seconds)");

		String trimmedSecret = rawSecretKey != null ? rawSecretKey.trim() : null;
		boolean hasNewSecret = safeProvider.requiresRemoteKeys() && trimmedSecret != null && !trimmedSecret.isEmpty();

		if (enabled && safeProvider.requiresRemoteKeys() && normalizedSiteKey == null) {
			throw new IllegalArgumentException("Site key is required when bot detection is enabled");
		}
		if (enabled && safeProvider.requiresRemoteKeys() && clearSecret && !hasNewSecret) {
			throw new IllegalArgumentException("Secret key is required when bot detection is enabled");
		}

		// Encrypt secret outside DB transaction so crypto never holds a HikariCP connection.
		String encryptedNewSecret = hasNewSecret
				? this.keyEncryptionService.encrypt(trimmedSecret, EncryptionContext.attackProtectionBotSecret(realmId))
				: null;

		return executeWrite(() -> {
			this.realmService.getById(realmId);
			RealmAttackProtection existing = loadOrDefaults(realmId);
			boolean providerChanged = existing.botProvider() != safeProvider;
			String finalEncryptedSecret;
			if (!safeProvider.requiresRemoteKeys()) {
				finalEncryptedSecret = null;
			}
			else if (encryptedNewSecret != null) {
				finalEncryptedSecret = encryptedNewSecret;
			}
			else if (clearSecret || providerChanged) {
				finalEncryptedSecret = null;
			}
			else {
				finalEncryptedSecret = existing.turnstileSecretKeyEncrypted();
			}

			if (enabled && safeProvider.requiresRemoteKeys()
					&& (finalEncryptedSecret == null || finalEncryptedSecret.isBlank())) {
				throw new IllegalArgumentException("Secret key is required when bot detection is enabled");
			}

			RealmAttackProtection saved = this.repository.save(existing.withBotDetection(
					enabled,
					safeProvider,
					normalizedSiteKey,
					finalEncryptedSecret,
					normalizedAllowlist,
					loginPolicy,
					signupPolicy,
					passwordResetPolicy,
					failureThreshold,
					failOpen,
					altchaDifficulty,
					altchaChallengeTtlSeconds,
					now()
			));
			evict(realmId);
			return saved;
		});
	}

	public RealmAttackProtection updateSignupProtection(
			UUID realmId,
			boolean blockDisposableEmails,
			boolean blockEmailSubaddresses,
			boolean preventUserEnumeration
	) {
		requireRealmId(realmId);
		return executeWrite(() -> {
			this.realmService.getById(realmId);
			RealmAttackProtection existing = loadOrDefaults(realmId);
			RealmAttackProtection saved = this.repository.save(existing.withSignupProtection(
					blockDisposableEmails,
					blockEmailSubaddresses,
					preventUserEnumeration,
					now()
			));
			evict(realmId);
			return saved;
		});
	}

	public Optional<String> decryptTurnstileSecret(RealmAttackProtection settings) {
		if (settings == null || !settings.hasTurnstileSecret()) {
			return Optional.empty();
		}
		return Optional.of(this.keyEncryptionService.decrypt(
				settings.turnstileSecretKeyEncrypted(),
				EncryptionContext.attackProtectionBotSecret(settings.realmId())
		));
	}

	@EventListener
	public void onRealmCreated(RealmCreatedEvent event) {
		if (event == null || event.realmId() == null) {
			return;
		}
		this.repository.insertDefaultIfAbsent(
				event.realmId(),
				event.bruteForceEnabled(),
				event.maxLoginFailures(),
				event.lockoutDurationSeconds(),
				now()
		);
		evict(event.realmId());
	}

	@EventListener
	public void onRealmSecurityPolicyUpdated(RealmSecurityPolicyUpdatedEvent event) {
		if (event == null || event.realmId() == null) {
			return;
		}
		RealmAttackProtection existing = loadOrDefaults(event.realmId());
		boolean useCustom = event.maxLoginFailures() != RealmAttackProtection.DEFAULT_MAX_FAILED_ATTEMPTS
				|| existing.failureWindowSeconds() != RealmAttackProtection.DEFAULT_FAILURE_WINDOW_SECONDS
				|| event.lockoutDurationSeconds() != RealmAttackProtection.DEFAULT_LOCKOUT_DURATION_SECONDS;
		this.repository.save(existing.withBruteForce(
				event.bruteForceEnabled(),
				useCustom,
				event.maxLoginFailures(),
				existing.failureWindowSeconds(),
				event.lockoutDurationSeconds(),
				existing.bruteForceAllowlist(),
				now()
		));
		evict(event.realmId());
	}

	public void clearCache() {
		this.cacheVersion.incrementAndGet();
		this.cacheByRealmId.invalidateAll();
	}

	private RealmAttackProtection loadOrDefaults(UUID realmId) {
		return this.repository.findByRealmId(realmId)
				.orElseGet(() -> RealmAttackProtection.defaults(realmId));
	}

	private void evict(UUID realmId) {
		this.cacheInvalidationService.publish(
				CacheInvalidationService.CACHE_ATTACK_PROTECTION_SETTINGS,
				realmId.toString()
		);
		CacheInvalidationService.runAfterCommit(() -> {
			this.cacheVersion.incrementAndGet();
			this.cacheByRealmId.invalidate(realmId);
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
			this.cacheByRealmId.invalidate(realmId);
		}
		catch (IllegalArgumentException ignored) {
		}
	}

	private static CachedSettings compile(RealmAttackProtection settings) {
		CompiledAllowLists allowLists = new CompiledAllowLists(
				IpAllowListMatcher.parseLenient(settings.turnstileIpAllowlist()),
				IpAllowListMatcher.parseLenient(settings.ipThrottleAllowlist()),
				IpAllowListMatcher.parseLenient(settings.bruteForceAllowlist())
		);
		return new CachedSettings(settings, allowLists);
	}

	private static String validateAndNormalizeAllowlist(String raw) {
		IpAllowListMatcher.ValidationResult validation = IpAllowListMatcher.validate(raw);
		if (validation.tooLong()) {
			throw new IllegalArgumentException(
					"IP allowlist must not exceed " + IpAllowListMatcher.MAX_ALLOWLIST_LENGTH + " characters");
		}
		if (!validation.valid()) {
			throw new IllegalArgumentException(
					"Invalid IP or CIDR entry: " + String.join(", ", validation.invalidEntries()));
		}
		return validation.normalized();
	}

	private <T> T executeRead(Supplier<T> action) {
		return this.readTx.execute(status -> action.get());
	}

	private <T> T executeWrite(Supplier<T> action) {
		return this.writeTx.execute(status -> action.get());
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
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

	private static void requireRealmId(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
	}

	private static void requireRange(int value, int min, int max, String label) {
		if (value < min || value > max) {
			throw new IllegalArgumentException(label + " must be between " + min + " and " + max);
		}
	}

	private static String trimToNull(String value) {
		if (value == null) {
			return null;
		}
		String trimmed = value.trim();
		return trimmed.isEmpty() ? null : trimmed;
	}

	public record CompiledAllowLists(
			IpAllowListMatcher turnstile,
			IpAllowListMatcher ipThrottle,
			IpAllowListMatcher bruteForce
	) {
	}

	private record CachedSettings(RealmAttackProtection settings, CompiledAllowLists allowLists) {
	}

}
