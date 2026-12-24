package com.yigitucun.warden.email.application;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;
import java.util.regex.Pattern;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import com.yigitucun.warden.email.infrastructure.RealmSmtpSettingsRepository;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.realm.application.RealmService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class RealmSmtpService {

	private static final long CACHE_MAX_SIZE = 500;
	private static final Duration CACHE_TTL = Duration.ofMinutes(2);
	private static final String CACHE_NAME = "realm-smtp";
	private static final int MAX_EMAIL_LENGTH = 254;
	private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^\\s@]+@[^\\s@.]+(?:\\.[^\\s@.]+)+$");

	private final RealmSmtpSettingsRepository repository;
	private final RealmService realmService;
	private final KeyEncryptionService keyEncryptionService;
	private final Clock clock;
	private final CacheInvalidationService cacheInvalidationService;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;
	private final AtomicLong cacheVersion = new AtomicLong();
	private final Cache<UUID, RealmSmtpSettings> cacheByRealmId = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.build();

	@Autowired
	public RealmSmtpService(
			RealmSmtpSettingsRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(repository, realmService, keyEncryptionService, Clock.systemUTC(), cacheInvalidationService, transactionManager);
	}

	public RealmSmtpService(
			RealmSmtpSettingsRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService
	) {
		this(repository, realmService, keyEncryptionService, Clock.systemUTC(), CacheInvalidationService.noop(), null);
	}

	RealmSmtpService(
			RealmSmtpSettingsRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			Clock clock
	) {
		this(repository, realmService, keyEncryptionService, clock, CacheInvalidationService.noop(), null);
	}

	RealmSmtpService(
			RealmSmtpSettingsRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			Clock clock,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this.repository = repository;
		this.realmService = realmService;
		this.keyEncryptionService = keyEncryptionService;
		this.clock = clock;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
		this.cacheInvalidationService.register(CACHE_NAME, this::handleRemoteInvalidation);
	}

	public Optional<RealmSmtpSettings> findByRealmId(UUID realmId) {
		RealmSmtpSettings settings = getOrDefaults(realmId);
		return settings.updatedAt() != null ? Optional.of(settings) : Optional.empty();
	}

	public RealmSmtpSettings getOrDefaults(UUID realmId) {
		requireRealmId(realmId);
		if (CacheInvalidationService.isInWriteTransaction()) {
			return this.repository.findByRealmId(realmId)
					.orElseGet(() -> RealmSmtpSettings.defaults(realmId));
		}
		RealmSmtpSettings cached = this.cacheByRealmId.getIfPresent(realmId);
		if (cached != null) {
			return cached;
		}
		long version = this.cacheVersion.get();
		RealmSmtpSettings resolved = executeRead(() -> this.repository.findByRealmId(realmId)
				.orElseGet(() -> RealmSmtpSettings.defaults(realmId)));
		if (this.cacheVersion.get() == version) {
			this.cacheByRealmId.put(realmId, resolved);
		}
		return resolved;
	}

	public RealmSmtpSettings saveSettings(
			UUID realmId,
			boolean enabled,
			String host,
			int port,
			String username,
			String rawPassword,
			String fromAddress,
			String fromName,
			boolean starttlsEnabled,
			boolean sslEnabled
	) {
		requireRealmId(realmId);

		String normalizedHost = trimToNull(host);
		String normalizedUsername = trimToNull(username);
		String normalizedFromAddress = trimToNull(fromAddress);
		String normalizedFromName = trimToNull(fromName);

		if (port < RealmSmtpSettings.MIN_PORT || port > RealmSmtpSettings.MAX_PORT) {
			throw new IllegalArgumentException(
					"SMTP port must be between " + RealmSmtpSettings.MIN_PORT + " and " + RealmSmtpSettings.MAX_PORT);
		}
		if (enabled) {
			if (normalizedHost == null) {
				throw new IllegalArgumentException("SMTP host is required when email is enabled");
			}
			if (normalizedFromAddress == null || !isValidEmail(normalizedFromAddress)) {
				throw new IllegalArgumentException("A valid from email address is required when email is enabled");
			}
		}
		else if (normalizedFromAddress != null && !isValidEmail(normalizedFromAddress)) {
			throw new IllegalArgumentException("From email address must be valid");
		}

		String normalizedPassword = rawPassword != null ? rawPassword.trim() : null;
		String newEncryptedPassword = (normalizedPassword != null && !normalizedPassword.isEmpty())
				? this.keyEncryptionService.encrypt(normalizedPassword)
				: null;

		return executeWrite(() -> {
			this.realmService.getById(realmId);
			String encryptedPassword = newEncryptedPassword != null
					? newEncryptedPassword
					: this.repository.findByRealmId(realmId)
							.map(RealmSmtpSettings::encryptedPassword)
							.orElse(null);

			RealmSmtpSettings toSave = new RealmSmtpSettings(
					realmId,
					enabled,
					normalizedHost,
					port,
					normalizedUsername,
					encryptedPassword,
					normalizedFromAddress,
					normalizedFromName,
					starttlsEnabled,
					sslEnabled,
					now()
			);
			RealmSmtpSettings saved = this.repository.save(toSave);
			evict(realmId);
			return saved;
		});
	}

	public void clearCache() {
		this.cacheVersion.incrementAndGet();
		this.cacheByRealmId.invalidateAll();
	}

	private void evict(UUID realmId) {
		this.cacheInvalidationService.publish(CACHE_NAME, realmId.toString());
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

	public Optional<String> decryptPassword(RealmSmtpSettings settings) {
		if (settings == null || !settings.hasPassword()) {
			return Optional.empty();
		}
		return Optional.of(this.keyEncryptionService.decrypt(settings.encryptedPassword()));
	}

	public static boolean isValidEmail(String email) {
		if (email == null) {
			return false;
		}
		String trimmed = email.trim();
		return !trimmed.isEmpty()
				&& trimmed.length() <= MAX_EMAIL_LENGTH
				&& EMAIL_PATTERN.matcher(trimmed).matches();
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static void requireRealmId(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
	}

	private static String trimToNull(String value) {
		if (value == null) {
			return null;
		}
		String trimmed = value.trim();
		return trimmed.isEmpty() ? null : trimmed;
	}

}
