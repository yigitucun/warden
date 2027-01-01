package com.yigitucun.warden.realm.application;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;
import java.util.regex.Pattern;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.realm.domain.AccessMode;
import com.yigitucun.warden.realm.domain.AccountLinkingMode;
import com.yigitucun.warden.realm.domain.MfaPolicy;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.domain.RealmSearchSummary;
import com.yigitucun.warden.realm.domain.SubFormat;
import com.yigitucun.warden.realm.infrastructure.RealmQueryRepository;
import com.yigitucun.warden.realm.infrastructure.RealmRepository;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.binder.cache.CaffeineCacheMetrics;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;
import com.yigitucun.warden.realm.infrastructure.RealmRuntimeHints;
import org.springframework.context.annotation.ImportRuntimeHints;

@ImportRuntimeHints(RealmRuntimeHints.class)
@Service
public class RealmService {

	public static final int DEFAULT_SEARCH_LIMIT = 20;
	public static final String CACHE_METRIC_BY_ID = "warden.realm.by_id";
	public static final String CACHE_METRIC_BY_NAME = "warden.realm.by_name";
	private static final int MAX_SEARCH_LIMIT = 50;
	private static final int MAX_SLUG_LENGTH = 64;
	private static final Pattern SLUG_PATTERN = Pattern.compile("^[a-z0-9]+(?:-[a-z0-9]+)*$");
	private static final long CACHE_MAX_SIZE = 500;
	private static final Duration CACHE_TTL = Duration.ofMinutes(2);
	private static final String CACHE_NAME = "realm";

	private final RealmRepository realmRepository;
	private final RealmQueryRepository realmQueryRepository;
	private final Clock clock;
	private final CacheInvalidationService cacheInvalidationService;
	private final ApplicationEventPublisher eventPublisher;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;
	private final AtomicLong cacheVersion = new AtomicLong();
	private final Cache<UUID, Realm> realmByIdCache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.recordStats()
			.build();
	private final Cache<String, Realm> realmByNameCache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.recordStats()
			.build();

	@Autowired
	public RealmService(
			RealmRepository realmRepository,
			RealmQueryRepository realmQueryRepository,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager,
			ApplicationEventPublisher eventPublisher,
			ObjectProvider<MeterRegistry> meterRegistryProvider
	) {
		this(
				realmRepository,
				realmQueryRepository,
				Clock.systemUTC(),
				cacheInvalidationService,
				transactionManager,
				eventPublisher,
				meterRegistryProvider != null ? meterRegistryProvider.getIfAvailable() : null
		);
	}

	public RealmService(RealmRepository realmRepository, CacheInvalidationService cacheInvalidationService) {
		this(realmRepository, null, Clock.systemUTC(), cacheInvalidationService, null, null, null);
	}

	public RealmService(RealmRepository realmRepository) {
		this(realmRepository, null, Clock.systemUTC(), CacheInvalidationService.noop(), null, null, null);
	}

	RealmService(RealmRepository realmRepository, Clock clock) {
		this(realmRepository, null, clock, CacheInvalidationService.noop(), null, null, null);
	}

	RealmService(RealmRepository realmRepository, Clock clock, CacheInvalidationService cacheInvalidationService) {
		this(realmRepository, null, clock, cacheInvalidationService, null, null, null);
	}

	RealmService(
			RealmRepository realmRepository,
			Clock clock,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(realmRepository, null, clock, cacheInvalidationService, transactionManager, null, null);
	}

	RealmService(
			RealmRepository realmRepository,
			RealmQueryRepository realmQueryRepository,
			Clock clock,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager,
			ApplicationEventPublisher eventPublisher
	) {
		this(realmRepository, realmQueryRepository, clock, cacheInvalidationService, transactionManager, eventPublisher, null);
	}

	RealmService(
			RealmRepository realmRepository,
			RealmQueryRepository realmQueryRepository,
			Clock clock,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager,
			ApplicationEventPublisher eventPublisher,
			@Nullable MeterRegistry meterRegistry
	) {
		this.realmRepository = realmRepository;
		this.realmQueryRepository = realmQueryRepository;
		this.clock = clock;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.eventPublisher = eventPublisher;
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
		this.cacheInvalidationService.register(CACHE_NAME, this::handleRemoteInvalidation);
		if (meterRegistry != null) {
			CaffeineCacheMetrics.monitor(meterRegistry, this.realmByIdCache, CACHE_METRIC_BY_ID);
			CaffeineCacheMetrics.monitor(meterRegistry, this.realmByNameCache, CACHE_METRIC_BY_NAME);
		}
	}

	public Realm create(String name, String displayName) {
		validateSlug(name);
		String normalizedDisplayName = normalizeDisplayName(displayName);

		return executeWrite(() -> {
			if (realmRepository.existsByName(name)) {
				throw new RealmAlreadyExistsException(name);
			}

			try {
				Realm saved = realmRepository.save(Realm.create(name, normalizedDisplayName, Instant.now(clock)));
				if (this.eventPublisher != null) {
					this.eventPublisher.publishEvent(new RealmCreatedEvent(
							saved.id(),
							saved.bruteForceEnabled(),
							saved.maxLoginFailures(),
							saved.lockoutDurationSeconds()
					));
				}
				evict(saved);
				return saved;
			}
			catch (DuplicateKeyException ex) {
				throw new RealmAlreadyExistsException(name);
			}
		});
	}

	public Realm update(UUID id, String displayName) {
		String normalizedDisplayName = normalizeDisplayName(displayName);
		return executeWrite(() -> {
			Realm existing = getById(id);
			Realm saved = realmRepository.save(existing.withDisplayName(normalizedDisplayName, Instant.now(clock)));
			evict(saved);
			return saved;
		});
	}

	public Realm updateSecurityPolicy(
			UUID id,
			int passwordMinLength,
			boolean passwordRequireUppercase,
			boolean passwordRequireLowercase,
			boolean passwordRequireDigit,
			boolean passwordRequireSpecial,
			boolean bruteForceEnabled,
			int maxLoginFailures,
			int lockoutDurationSeconds
	) {
		return executeWrite(() -> {
			Realm existing = getById(id);
			return updateSecurityPolicy(
					id,
					passwordMinLength,
					passwordRequireUppercase,
					passwordRequireLowercase,
					passwordRequireDigit,
					passwordRequireSpecial,
					bruteForceEnabled,
					maxLoginFailures,
					lockoutDurationSeconds,
					existing.mfaRequired(),
					existing.passkeysEnabled()
			);
		});
	}

	public Realm updateSecurityPolicy(
			UUID id,
			int passwordMinLength,
			boolean passwordRequireUppercase,
			boolean passwordRequireLowercase,
			boolean passwordRequireDigit,
			boolean passwordRequireSpecial,
			boolean bruteForceEnabled,
			int maxLoginFailures,
			int lockoutDurationSeconds,
			boolean mfaRequired
	) {
		return executeWrite(() -> {
			Realm existing = getById(id);
			return updateSecurityPolicy(
					id,
					passwordMinLength,
					passwordRequireUppercase,
					passwordRequireLowercase,
					passwordRequireDigit,
					passwordRequireSpecial,
					bruteForceEnabled,
					maxLoginFailures,
					lockoutDurationSeconds,
					mfaRequired,
					existing.passkeysEnabled()
			);
		});
	}

	public Realm updateSecurityPolicy(
			UUID id,
			int passwordMinLength,
			boolean passwordRequireUppercase,
			boolean passwordRequireLowercase,
			boolean passwordRequireDigit,
			boolean passwordRequireSpecial,
			boolean bruteForceEnabled,
			int maxLoginFailures,
			int lockoutDurationSeconds,
			boolean mfaRequired,
			boolean passkeysEnabled
	) {
		return executeWrite(() -> {
			Realm existing = getById(id);
			return updateSecurityPolicy(
					id,
					passwordMinLength,
					passwordRequireUppercase,
					passwordRequireLowercase,
					passwordRequireDigit,
					passwordRequireSpecial,
					bruteForceEnabled,
					maxLoginFailures,
					lockoutDurationSeconds,
					mfaRequired,
					passkeysEnabled,
					existing.requireNonVerifiableCallbackConfirmation()
			);
		});
	}

	public Realm updateSecurityPolicy(
			UUID id,
			int passwordMinLength,
			boolean passwordRequireUppercase,
			boolean passwordRequireLowercase,
			boolean passwordRequireDigit,
			boolean passwordRequireSpecial,
			boolean bruteForceEnabled,
			int maxLoginFailures,
			int lockoutDurationSeconds,
			boolean mfaRequired,
			boolean passkeysEnabled,
			boolean requireNonVerifiableCallbackConfirmation
	) {
		if (passwordMinLength < Realm.MIN_PASSWORD_MIN_LENGTH || passwordMinLength > Realm.MAX_PASSWORD_MIN_LENGTH) {
			throw new IllegalArgumentException(
					"Password minimum length must be between " + Realm.MIN_PASSWORD_MIN_LENGTH
							+ " and " + Realm.MAX_PASSWORD_MIN_LENGTH);
		}
		if (maxLoginFailures < Realm.MIN_MAX_LOGIN_FAILURES || maxLoginFailures > Realm.MAX_MAX_LOGIN_FAILURES) {
			throw new IllegalArgumentException(
					"Max login failures must be between " + Realm.MIN_MAX_LOGIN_FAILURES
							+ " and " + Realm.MAX_MAX_LOGIN_FAILURES);
		}
		if (lockoutDurationSeconds < Realm.MIN_LOCKOUT_DURATION_SECONDS
				|| lockoutDurationSeconds > Realm.MAX_LOCKOUT_DURATION_SECONDS) {
			throw new IllegalArgumentException(
					"Lockout duration must be between " + Realm.MIN_LOCKOUT_DURATION_SECONDS
							+ " and " + Realm.MAX_LOCKOUT_DURATION_SECONDS + " seconds");
		}
		return executeWrite(() -> {
			Realm existing = getById(id);
			Realm saved = realmRepository.save(existing.withSecurityPolicy(
					passwordMinLength,
					passwordRequireUppercase,
					passwordRequireLowercase,
					passwordRequireDigit,
					passwordRequireSpecial,
					bruteForceEnabled,
					maxLoginFailures,
					lockoutDurationSeconds,
					mfaRequired,
					passkeysEnabled,
					requireNonVerifiableCallbackConfirmation,
					Instant.now(clock)
			));
			if (this.eventPublisher != null) {
				this.eventPublisher.publishEvent(new RealmSecurityPolicyUpdatedEvent(
						saved.id(),
						saved.bruteForceEnabled(),
						saved.maxLoginFailures(),
						saved.lockoutDurationSeconds()
				));
			}
			evict(saved);
			return saved;
		});
	}

	/**
	 * Keeps legacy brute-force columns on {@code realms} synchronized when updated from
	 * Attack Protection settings without re-emitting {@link RealmSecurityPolicyUpdatedEvent}.
	 */
	public Realm syncBruteForceFromAttackProtection(
			UUID id,
			boolean bruteForceEnabled,
			int maxFailedAttempts,
			int lockoutDurationSeconds
	) {
		return executeWrite(() -> {
			Realm existing = getById(id);
			Realm saved = realmRepository.save(existing.withSecurityPolicy(
					existing.passwordMinLength(),
					existing.passwordRequireUppercase(),
					existing.passwordRequireLowercase(),
					existing.passwordRequireDigit(),
					existing.passwordRequireSpecial(),
					bruteForceEnabled,
					maxFailedAttempts,
					lockoutDurationSeconds,
					existing.mfaRequired(),
					existing.passkeysEnabled(),
					Instant.now(clock)
			));
			evict(saved);
			return saved;
		});
	}

	public Realm updateSelfServiceSettings(
			UUID id,
			boolean registrationEnabled,
			boolean emailVerificationRequired,
			boolean passwordResetEnabled
	) {
		return executeWrite(() -> {
			Realm existing = getById(id);
			if (emailVerificationRequired
					&& !existing.emailVerificationLinkEnabled()
					&& !existing.emailVerificationCodeEnabled()) {
				throw new IllegalArgumentException(
						"At least one email verification method (link or code) must be enabled when email verification is required");
			}
			Realm saved = realmRepository.save(existing.withSelfServiceSettings(
					registrationEnabled,
					emailVerificationRequired,
					passwordResetEnabled,
					Instant.now(clock)
			));
			evict(saved);
			return saved;
		});
	}

	public Realm updateEmailAuthSettings(
			UUID id,
			boolean emailVerificationLinkEnabled,
			boolean emailVerificationCodeEnabled,
			boolean passwordlessEmailOtpEnabled,
			boolean passwordlessMagicLinkEnabled
	) {
		return executeWrite(() -> {
			Realm existing = getById(id);
			if (existing.emailVerificationRequired()
					&& !emailVerificationLinkEnabled
					&& !emailVerificationCodeEnabled) {
				throw new IllegalArgumentException(
						"At least one email verification method (link or code) must be enabled when email verification is required");
			}
			Realm saved = realmRepository.save(existing.withEmailAuthSettings(
					emailVerificationLinkEnabled,
					emailVerificationCodeEnabled,
					passwordlessEmailOtpEnabled,
					passwordlessMagicLinkEnabled,
					Instant.now(clock)
			));
			evict(saved);
			return saved;
		});
	}

	public Realm updateSelfServiceAndEmailAuthSettings(
			UUID id,
			boolean registrationEnabled,
			boolean emailVerificationRequired,
			boolean passwordResetEnabled,
			boolean emailVerificationLinkEnabled,
			boolean emailVerificationCodeEnabled,
			boolean passwordlessEmailOtpEnabled,
			boolean passwordlessMagicLinkEnabled
	) {
		if (emailVerificationRequired && !emailVerificationLinkEnabled && !emailVerificationCodeEnabled) {
			throw new IllegalArgumentException(
					"At least one email verification method (link or code) must be enabled when email verification is required");
		}
		return executeWrite(() -> {
			Realm existing = getById(id);
			Instant now = Instant.now(clock);
			Realm updated = existing
					.withSelfServiceSettings(registrationEnabled, emailVerificationRequired, passwordResetEnabled, now)
					.withEmailAuthSettings(
							emailVerificationLinkEnabled,
							emailVerificationCodeEnabled,
							passwordlessEmailOtpEnabled,
							passwordlessMagicLinkEnabled,
							now
					);
			Realm saved = realmRepository.save(updated);
			evict(saved);
			return saved;
		});
	}

	public Realm updateAccessSettings(
			UUID id,
			AccessMode accessMode,
			boolean allowlistEnabled
	) {
		if (accessMode == null) {
			throw new IllegalArgumentException("Access mode must not be null");
		}
		return executeWrite(() -> {
			Realm existing = getById(id);
			Realm saved = realmRepository.save(existing.withAccessSettings(
					accessMode,
					allowlistEnabled,
					Instant.now(clock)
			));
			evict(saved);
			return saved;
		});
	}

	public Realm updateAccountLinkingSettings(
			UUID id,
			AccountLinkingMode accountLinkingMode,
			boolean allowSelfServiceAccountLinking
	) {
		if (accountLinkingMode == null) {
			throw new IllegalArgumentException("Account linking mode must not be null");
		}
		return executeWrite(() -> {
			Realm existing = getById(id);
			Realm saved = realmRepository.save(existing.withAccountLinkingSettings(
					accountLinkingMode,
					allowSelfServiceAccountLinking,
					Instant.now(clock)
			));
			evict(saved);
			return saved;
		});
	}

	public Realm updateDeviceFlowSettings(
			UUID id,
			int deviceCodeTtlSeconds,
			int devicePollingIntervalSeconds
	) {
		if (deviceCodeTtlSeconds < Realm.MIN_DEVICE_CODE_TTL_SECONDS
				|| deviceCodeTtlSeconds > Realm.MAX_DEVICE_CODE_TTL_SECONDS) {
			throw new IllegalArgumentException(
					"Device code TTL must be between " + Realm.MIN_DEVICE_CODE_TTL_SECONDS
							+ " and " + Realm.MAX_DEVICE_CODE_TTL_SECONDS + " seconds");
		}
		if (devicePollingIntervalSeconds < Realm.MIN_DEVICE_POLLING_INTERVAL_SECONDS
				|| devicePollingIntervalSeconds > Realm.MAX_DEVICE_POLLING_INTERVAL_SECONDS) {
			throw new IllegalArgumentException(
					"Device polling interval must be between " + Realm.MIN_DEVICE_POLLING_INTERVAL_SECONDS
							+ " and " + Realm.MAX_DEVICE_POLLING_INTERVAL_SECONDS + " seconds");
		}
		return executeWrite(() -> {
			Realm existing = getById(id);
			Realm saved = realmRepository.save(existing.withDeviceFlowSettings(
					deviceCodeTtlSeconds,
					devicePollingIntervalSeconds,
					Instant.now(clock)
			));
			evict(saved);
			return saved;
		});
	}

	public Realm updateHomeRealmDiscoveryEnabled(UUID id, boolean homeRealmDiscoveryEnabled) {
		return executeWrite(() -> {
			Realm existing = getById(id);
			Realm saved = realmRepository.save(existing.withHomeRealmDiscoveryEnabled(
					homeRealmDiscoveryEnabled,
					Instant.now(clock)
			));
			evict(saved);
			return saved;
		});
	}

	public Realm updateEmailMfaConfig(
			UUID id,
			boolean emailMfaEnabled,
			int emailMfaCodeLength,
			int emailMfaCodeLifetimeMinutes
	) {
		if (emailMfaCodeLength < Realm.MIN_EMAIL_MFA_CODE_LENGTH
				|| emailMfaCodeLength > Realm.MAX_EMAIL_MFA_CODE_LENGTH) {
			throw new IllegalArgumentException(
					"Email MFA code length must be between " + Realm.MIN_EMAIL_MFA_CODE_LENGTH
							+ " and " + Realm.MAX_EMAIL_MFA_CODE_LENGTH);
		}
		if (emailMfaCodeLifetimeMinutes < Realm.MIN_EMAIL_MFA_CODE_LIFETIME_MINUTES
				|| emailMfaCodeLifetimeMinutes > Realm.MAX_EMAIL_MFA_CODE_LIFETIME_MINUTES) {
			throw new IllegalArgumentException(
					"Email MFA code lifetime must be between " + Realm.MIN_EMAIL_MFA_CODE_LIFETIME_MINUTES
							+ " and " + Realm.MAX_EMAIL_MFA_CODE_LIFETIME_MINUTES + " minutes");
		}
		return executeWrite(() -> {
			Realm existing = getById(id);
			if (!emailMfaEnabled && existing.mfaPolicy().isEnforced()
					&& !existing.totpMfaEnabled() && !existing.isWebAuthnMfaUsable()) {
				throw new IllegalStateException(
						"Cannot disable Email MFA while MFA is required and no other MFA strategy is enabled");
			}
			Realm saved = realmRepository.save(existing.withEmailMfaConfig(
					emailMfaEnabled,
					emailMfaCodeLength,
					emailMfaCodeLifetimeMinutes,
					Instant.now(clock)
			));
			evict(saved);
			return saved;
		});
	}

	public Realm updateMfaPolicy(UUID id, MfaPolicy policy) {
		if (policy == null) {
			throw new IllegalArgumentException("MFA policy must not be null");
		}
		return executeWrite(() -> {
			Realm existing = getById(id);
			if (policy.isEnforced() && !existing.hasAnyEnabledMfaStrategy()) {
				throw new IllegalArgumentException(
						"At least one MFA strategy (TOTP, Email OTP, or WebAuthn 2FA) must be enabled when MFA is required");
			}
			Realm saved = realmRepository.save(existing.withMfaPolicy(policy, Instant.now(clock)));
			evict(saved);
			return saved;
		});
	}

	public Realm updateMfaSettings(
			UUID id,
			boolean totpMfaEnabled,
			boolean recoveryCodesEnabled,
			boolean webauthnMfaEnabled,
			boolean trustedDeviceEnabled,
			int trustedDeviceTtlDays,
			MfaPolicy policy
	) {
		if (policy == null) {
			throw new IllegalArgumentException("MFA policy must not be null");
		}
		if (recoveryCodesEnabled && !totpMfaEnabled) {
			throw new IllegalArgumentException("Recovery codes require Authenticator App (TOTP) to be enabled");
		}
		if (trustedDeviceTtlDays < Realm.MIN_TRUSTED_DEVICE_TTL_DAYS
				|| trustedDeviceTtlDays > Realm.MAX_TRUSTED_DEVICE_TTL_DAYS) {
			throw new IllegalArgumentException(
					"Trusted device TTL must be between " + Realm.MIN_TRUSTED_DEVICE_TTL_DAYS
							+ " and " + Realm.MAX_TRUSTED_DEVICE_TTL_DAYS + " days");
		}
		return executeWrite(() -> {
			Realm existing = getById(id);
			if (webauthnMfaEnabled && !existing.passkeysEnabled()) {
				throw new IllegalArgumentException("WebAuthn 2FA requires Passkeys to be enabled in Realm Settings");
			}
			boolean anyStrategyEnabled = totpMfaEnabled
					|| existing.emailMfaEnabled()
					|| (webauthnMfaEnabled && existing.passkeysEnabled());
			if (policy.isEnforced() && !anyStrategyEnabled) {
				throw new IllegalArgumentException(
						"At least one MFA strategy (TOTP, Email OTP, or WebAuthn 2FA) must be enabled when MFA is required");
			}
			Realm saved = realmRepository.save(existing.withMfaSettings(
					totpMfaEnabled,
					recoveryCodesEnabled,
					webauthnMfaEnabled,
					trustedDeviceEnabled,
					trustedDeviceTtlDays,
					policy,
					Instant.now(clock)
			));
			evict(saved);
			return saved;
		});
	}

	public Realm updatePasswordHistoryCount(UUID id, int passwordHistoryCount) {
		if (passwordHistoryCount < Realm.MIN_PASSWORD_HISTORY_COUNT
				|| passwordHistoryCount > Realm.MAX_PASSWORD_HISTORY_COUNT) {
			throw new IllegalArgumentException(
					"Password history count must be between " + Realm.MIN_PASSWORD_HISTORY_COUNT
							+ " and " + Realm.MAX_PASSWORD_HISTORY_COUNT);
		}
		return executeWrite(() -> {
			Realm existing = getById(id);
			Realm saved = realmRepository.save(existing.withPasswordHistoryCount(passwordHistoryCount, Instant.now(clock)));
			evict(saved);
			return saved;
		});
	}

	public Realm updateSubFormat(UUID id, SubFormat subFormat) {
		if (subFormat == null) {
			throw new IllegalArgumentException("Subject identifier format must not be null");
		}
		return executeWrite(() -> {
			Realm existing = getById(id);
			Realm saved = realmRepository.save(existing.withSubFormat(subFormat, Instant.now(clock)));
			evict(saved);
			return saved;
		});
	}

	public Realm setEnabled(UUID id, boolean enabled) {
		return executeWrite(() -> {
			Realm existing = getById(id);
			if (!enabled && existing.isMaster()) {
				throw new IllegalStateException("Master realm cannot be disabled");
			}
			if (existing.enabled() == enabled) {
				return existing;
			}
			Realm saved = realmRepository.save(existing.withEnabled(enabled, Instant.now(clock)));
			evict(saved);
			return saved;
		});
	}

	public void delete(UUID id) {
		executeWrite(() -> {
			Realm existing = getById(id);
			if (existing.isMaster()) {
				throw new IllegalStateException("Master realm cannot be deleted");
			}
			realmRepository.deleteById(id);
			evict(existing);
			return null;
		});
	}

	public Optional<Realm> findByName(String name) {
		if (name == null || name.isBlank()) {
			return Optional.empty();
		}
		if (CacheInvalidationService.isInWriteTransaction()) {
			return realmRepository.findByName(name);
		}
		Realm cached = this.realmByNameCache.getIfPresent(name);
		if (cached != null) {
			return Optional.of(cached);
		}
		long version = this.cacheVersion.get();
		Optional<Realm> loaded = executeRead(() -> realmRepository.findByName(name));
		if (loaded.isPresent() && this.cacheVersion.get() == version) {
			cache(loaded.get());
		}
		return loaded;
	}

	public Realm getByName(String name) {
		return findByName(name)
				.orElseThrow(() -> new RealmNotFoundException("Realm not found: " + name));
	}

	public Optional<Realm> findById(UUID id) {
		if (id == null) {
			return Optional.empty();
		}
		if (CacheInvalidationService.isInWriteTransaction()) {
			return realmRepository.findById(id);
		}
		Realm cached = this.realmByIdCache.getIfPresent(id);
		if (cached != null) {
			return Optional.of(cached);
		}
		long version = this.cacheVersion.get();
		Optional<Realm> loaded = executeRead(() -> realmRepository.findById(id));
		if (loaded.isPresent() && this.cacheVersion.get() == version) {
			cache(loaded.get());
		}
		return loaded;
	}

	public Realm getById(UUID id) {
		return findById(id)
				.orElseThrow(() -> new RealmNotFoundException("Realm not found: " + id));
	}

	public List<Realm> findAll() {
		return executeRead(realmRepository::findAllByOrderByNameAsc);
	}

	public List<RealmSearchSummary> search(String searchQuery, int limit) {
		int safeLimit = Math.clamp(limit <= 0 ? DEFAULT_SEARCH_LIMIT : limit, 1, MAX_SEARCH_LIMIT);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();
		if (this.realmQueryRepository != null) {
			return executeRead(() -> this.realmQueryRepository.search(normalizedQuery, safeLimit));
		}
		List<Realm> all = findAll();
		if (normalizedQuery == null) {
			return all.stream()
					.limit(safeLimit)
					.map(RealmSearchSummary::from)
					.toList();
		}
		String lower = normalizedQuery.toLowerCase(Locale.ROOT);
		return all.stream()
				.filter(realm -> realm.name().toLowerCase(Locale.ROOT).contains(lower)
						|| (realm.displayName() != null && realm.displayName().toLowerCase(Locale.ROOT).contains(lower)))
				.limit(safeLimit)
				.map(RealmSearchSummary::from)
				.toList();
	}

	public void clearCache() {
		this.cacheVersion.incrementAndGet();
		this.realmByIdCache.invalidateAll();
		this.realmByNameCache.invalidateAll();
	}

	private void cache(Realm realm) {
		this.realmByIdCache.put(realm.id(), realm);
		this.realmByNameCache.put(realm.name(), realm);
	}

	private void evict(Realm realm) {
		UUID realmId = realm.id();
		String realmName = realm.name();
		this.cacheInvalidationService.publish(CACHE_NAME, realmId + "/" + realmName);
		CacheInvalidationService.runAfterCommit(() -> {
			this.cacheVersion.incrementAndGet();
			this.realmByIdCache.invalidate(realmId);
			this.realmByNameCache.invalidate(realmName);
		});
	}

	private void handleRemoteInvalidation(String key) {
		if (CacheInvalidationPayload.WILDCARD.equals(key)) {
			clearCache();
			return;
		}
		int sep = key.indexOf('/');
		if (sep <= 0 || sep >= key.length() - 1) {
			return;
		}
		try {
			UUID id = UUID.fromString(key.substring(0, sep));
			String name = key.substring(sep + 1);
			this.cacheVersion.incrementAndGet();
			this.realmByIdCache.invalidate(id);
			this.realmByNameCache.invalidate(name);
		}
		catch (IllegalArgumentException ignored) {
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

	private static void validateSlug(String name) {
		if (name == null || name.isBlank()) {
			throw new IllegalArgumentException("Realm slug must not be blank");
		}
		if (name.length() > MAX_SLUG_LENGTH || !SLUG_PATTERN.matcher(name).matches()) {
			throw new IllegalArgumentException("Realm slug must contain only lowercase letters, digits, and single hyphens");
		}
	}

	private static String normalizeDisplayName(String displayName) {
		if (displayName == null || displayName.isBlank()) {
			throw new IllegalArgumentException("Realm display name must not be blank");
		}
		return displayName.trim();
	}

}
