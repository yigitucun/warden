package com.yigitucun.warden.email.application;

import java.net.InetAddress;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;
import java.util.regex.Pattern;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.email.domain.EmailProviderType;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import com.yigitucun.warden.email.infrastructure.RealmSmtpSettingsRepository;
import com.yigitucun.warden.jwk.application.EncryptionContext;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.outbound.OutboundUrlValidator;
import com.yigitucun.warden.realm.application.RealmService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;
import com.yigitucun.warden.email.infrastructure.EmailRuntimeHints;
import org.springframework.context.annotation.ImportRuntimeHints;

@ImportRuntimeHints(EmailRuntimeHints.class)
@Service
public class RealmSmtpService {

	private static final long CACHE_MAX_SIZE = 500;
	private static final Duration CACHE_TTL = Duration.ofMinutes(2);
	private static final String CACHE_NAME = CacheInvalidationService.CACHE_REALM_SMTP;
	private static final int MAX_EMAIL_LENGTH = 254;
	private static final int MAX_DOMAIN_LENGTH = 253;
	private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^\\s@]+@[^\\s@.]+(?:\\.[^\\s@.]+)+$");
	private static final Pattern MAILGUN_DOMAIN_PATTERN = Pattern.compile(
			"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$");
	private static final Pattern AWS_REGION_PATTERN = Pattern.compile("^[a-z]{2}(-[a-z]+)+-\\d+$");
	private static final Set<String> SENDGRID_REGIONS = Set.of("global", "eu");
	private static final Set<String> MAILGUN_REGIONS = Set.of("us", "eu");

	private final RealmSmtpSettingsRepository repository;
	private final RealmService realmService;
	private final KeyEncryptionService keyEncryptionService;
	private final OutboundUrlValidator urlValidator;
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
			PlatformTransactionManager transactionManager,
			@Value("${warden.email.allow-insecure-targets:false}") boolean allowInsecureTargets,
			ObjectProvider<OutboundUrlValidator.DnsResolver> dnsResolverProvider
	) {
		this(
				repository,
				realmService,
				keyEncryptionService,
				new OutboundUrlValidator(allowInsecureTargets, resolveDnsResolver(dnsResolverProvider)),
				Clock.systemUTC(),
				cacheInvalidationService,
				transactionManager
		);
	}

	private static OutboundUrlValidator.DnsResolver resolveDnsResolver(
			ObjectProvider<OutboundUrlValidator.DnsResolver> dnsResolverProvider
	) {
		return dnsResolverProvider != null
				? dnsResolverProvider.getIfAvailable(() -> InetAddress::getAllByName)
				: InetAddress::getAllByName;
	}

	public RealmSmtpService(
			RealmSmtpSettingsRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(
				repository,
				realmService,
				keyEncryptionService,
				new OutboundUrlValidator(false),
				Clock.systemUTC(),
				cacheInvalidationService,
				transactionManager
		);
	}

	public RealmSmtpService(
			RealmSmtpSettingsRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService
	) {
		this(
				repository,
				realmService,
				keyEncryptionService,
				new OutboundUrlValidator(false),
				Clock.systemUTC(),
				CacheInvalidationService.noop(),
				null
		);
	}

	RealmSmtpService(
			RealmSmtpSettingsRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			Clock clock
	) {
		this(
				repository,
				realmService,
				keyEncryptionService,
				new OutboundUrlValidator(false),
				clock,
				CacheInvalidationService.noop(),
				null
		);
	}

	RealmSmtpService(
			RealmSmtpSettingsRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			OutboundUrlValidator urlValidator
	) {
		this(
				repository,
				realmService,
				keyEncryptionService,
				urlValidator,
				Clock.systemUTC(),
				CacheInvalidationService.noop(),
				null
		);
	}

	RealmSmtpService(
			RealmSmtpSettingsRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			Clock clock,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(
				repository,
				realmService,
				keyEncryptionService,
				new OutboundUrlValidator(false),
				clock,
				cacheInvalidationService,
				transactionManager
		);
	}

	RealmSmtpService(
			RealmSmtpSettingsRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			OutboundUrlValidator urlValidator,
			Clock clock,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this.repository = repository;
		this.realmService = realmService;
		this.keyEncryptionService = keyEncryptionService;
		this.urlValidator = urlValidator != null ? urlValidator : new OutboundUrlValidator(false);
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
		return saveProviderSettings(
				realmId,
				enabled,
				EmailProviderType.SMTP,
				null,
				null,
				null,
				false,
				host,
				port,
				username,
				rawPassword,
				false,
				fromAddress,
				fromName,
				starttlsEnabled,
				sslEnabled
		);
	}

	public static final class PreparedProviderSettings {

		private final boolean enabled;
		private final EmailProviderType providerType;
		private final String region;
		private final String domain;
		private final String rawApiKey;
		private final boolean clearApiKey;
		private final String host;
		private final int port;
		private final String username;
		private final String rawPassword;
		private final boolean clearPassword;
		private final String fromAddress;
		private final String fromName;
		private final boolean starttlsEnabled;
		private final boolean sslEnabled;

		PreparedProviderSettings(
				boolean enabled,
				EmailProviderType providerType,
				String region,
				String domain,
				String rawApiKey,
				boolean clearApiKey,
				String host,
				int port,
				String username,
				String rawPassword,
				boolean clearPassword,
				String fromAddress,
				String fromName,
				boolean starttlsEnabled,
				boolean sslEnabled
		) {
			this.enabled = enabled;
			this.providerType = providerType;
			this.region = region;
			this.domain = domain;
			this.rawApiKey = rawApiKey;
			this.clearApiKey = clearApiKey;
			this.host = host;
			this.port = port;
			this.username = username;
			this.rawPassword = rawPassword;
			this.clearPassword = clearPassword;
			this.fromAddress = fromAddress;
			this.fromName = fromName;
			this.starttlsEnabled = starttlsEnabled;
			this.sslEnabled = sslEnabled;
		}

	}

	/**
	 * Validates email provider fields and runs SMTP host DNS/SSRF validation strictly outside
	 * any database transaction.
	 */
	public PreparedProviderSettings prepareProviderSettings(
			boolean enabled,
			EmailProviderType providerType,
			String providerRegion,
			String providerDomain,
			String rawApiKey,
			boolean clearApiKey,
			String host,
			int port,
			String username,
			String rawPassword,
			boolean clearPassword,
			String fromAddress,
			String fromName,
			boolean starttlsEnabled,
			boolean sslEnabled
	) {
		EmailProviderType effectiveProvider = providerType != null ? providerType : EmailProviderType.SMTP;

		rejectControlChars(host, "Host");
		rejectControlChars(username, "Username");
		rejectControlChars(providerRegion, "Region");
		rejectControlChars(providerDomain, "Domain");
		rejectControlChars(fromAddress, "From address");
		rejectControlChars(fromName, "From name");

		String normalizedHost = trimToNull(host);
		String normalizedUsername = trimToNull(username);
		String normalizedRegion = normalizeRegion(effectiveProvider, providerRegion);
		String normalizedDomain = trimToNull(providerDomain);
		String normalizedFromAddress = trimToNull(fromAddress);
		String normalizedFromName = trimToNull(fromName);
		int effectivePort = port > 0 ? port : RealmSmtpSettings.DEFAULT_PORT;

		if (effectivePort < RealmSmtpSettings.MIN_PORT || effectivePort > RealmSmtpSettings.MAX_PORT) {
			throw new IllegalArgumentException(
					"SMTP port must be between " + RealmSmtpSettings.MIN_PORT + " and " + RealmSmtpSettings.MAX_PORT);
		}

		// Validate From address (plain addr@domain or Display Name <addr@domain>)
		if (normalizedFromAddress != null && !isValidFromAddress(normalizedFromAddress)) {
			throw new IllegalArgumentException("From email address must be valid");
		}
		if (enabled && normalizedFromAddress == null) {
			throw new IllegalArgumentException("A valid from email address is required when email is enabled");
		}

		// Provider-specific non-secret validation
		boolean effectiveStartTls = starttlsEnabled;
		boolean effectiveSsl = sslEnabled;
		switch (effectiveProvider) {
			case RESEND -> {
				normalizedHost = null;
				normalizedUsername = null;
				normalizedRegion = null;
				normalizedDomain = null;
			}
			case SENDGRID -> {
				normalizedHost = null;
				normalizedUsername = null;
				normalizedDomain = null;
				if (!SENDGRID_REGIONS.contains(normalizedRegion)) {
					throw new IllegalArgumentException("SendGrid region must be 'global' or 'eu'");
				}
			}
			case MAILGUN -> {
				normalizedHost = null;
				normalizedUsername = null;
				if (!MAILGUN_REGIONS.contains(normalizedRegion)) {
					throw new IllegalArgumentException("Mailgun region must be 'us' or 'eu'");
				}
				if (enabled || normalizedDomain != null) {
					normalizedDomain = validateMailgunDomain(normalizedDomain);
				}
			}
			case AMAZON_SES -> {
				normalizedDomain = null;
				if (enabled || normalizedRegion != null) {
					normalizedRegion = validateAwsRegion(normalizedRegion);
				}
				normalizedHost = normalizedRegion != null
						? "email-smtp." + normalizedRegion + ".amazonaws.com"
						: null;
				if (effectivePort == 465) {
					effectiveSsl = true;
					effectiveStartTls = false;
				}
				else {
					effectiveSsl = false;
					effectiveStartTls = true;
				}
				if (enabled && normalizedUsername == null) {
					throw new IllegalArgumentException("SMTP username is required for Amazon SES");
				}
			}
			case SMTP -> {
				normalizedRegion = null;
				normalizedDomain = null;
				if (enabled && normalizedHost == null) {
					throw new IllegalArgumentException("SMTP host is required when email is enabled");
				}
				if (normalizedHost != null) {
					normalizedHost = this.urlValidator.validateHostForSave(normalizedHost, effectivePort, "SMTP host");
				}
			}
		}

		return new PreparedProviderSettings(
				enabled,
				effectiveProvider,
				normalizedRegion,
				normalizedDomain,
				rawApiKey,
				clearApiKey,
				normalizedHost,
				effectivePort,
				normalizedUsername,
				rawPassword,
				clearPassword,
				normalizedFromAddress,
				normalizedFromName,
				effectiveStartTls,
				effectiveSsl
		);
	}

	public RealmSmtpSettings saveProviderSettings(
			UUID realmId,
			boolean enabled,
			EmailProviderType providerType,
			String providerRegion,
			String providerDomain,
			String rawApiKey,
			boolean clearApiKey,
			String host,
			int port,
			String username,
			String rawPassword,
			boolean clearPassword,
			String fromAddress,
			String fromName,
			boolean starttlsEnabled,
			boolean sslEnabled
	) {
		requireRealmId(realmId);
		PreparedProviderSettings prepared = prepareProviderSettings(
				enabled,
				providerType,
				providerRegion,
				providerDomain,
				rawApiKey,
				clearApiKey,
				host,
				port,
				username,
				rawPassword,
				clearPassword,
				fromAddress,
				fromName,
				starttlsEnabled,
				sslEnabled
		);
		return savePreparedProviderSettings(realmId, prepared);
	}

	public RealmSmtpSettings savePreparedProviderSettings(UUID realmId, PreparedProviderSettings prepared) {
		requireRealmId(realmId);
		if (prepared == null) {
			throw new IllegalArgumentException("Prepared provider settings are required");
		}
		EmailProviderType effectiveProvider = prepared.providerType;
		boolean enabled = prepared.enabled;
		boolean clearApiKey = prepared.clearApiKey;
		boolean clearPassword = prepared.clearPassword;

		// Encrypt secrets outside the DB write transaction when called standalone.
		String trimmedApiKey = prepared.rawApiKey != null ? prepared.rawApiKey.trim() : null;
		String newEncryptedApiKey = (effectiveProvider.isHttpApi() && trimmedApiKey != null && !trimmedApiKey.isEmpty())
				? this.keyEncryptionService.encrypt(trimmedApiKey, EncryptionContext.smtpApiKey(realmId))
				: null;

		String trimmedPassword = prepared.rawPassword != null ? prepared.rawPassword.trim() : null;
		String newEncryptedPassword = (effectiveProvider.isSmtp() && trimmedPassword != null && !trimmedPassword.isEmpty())
				? this.keyEncryptionService.encrypt(trimmedPassword, EncryptionContext.smtpPassword(realmId))
				: null;

		return executeWrite(() -> {
			this.realmService.getById(realmId);
			boolean needsExistingLookup = (effectiveProvider.isHttpApi() && newEncryptedApiKey == null && !clearApiKey)
					|| (effectiveProvider.isSmtp() && newEncryptedPassword == null && !clearPassword);
			RealmSmtpSettings existing = needsExistingLookup
					? this.repository.findByRealmId(realmId).orElse(null)
					: null;
			boolean providerChanged = existing != null && existing.providerType() != effectiveProvider;

			String apiKeyEncrypted;
			if (!effectiveProvider.isHttpApi()) {
				apiKeyEncrypted = null;
			}
			else if (newEncryptedApiKey != null) {
				apiKeyEncrypted = newEncryptedApiKey;
			}
			else if (clearApiKey || providerChanged) {
				apiKeyEncrypted = null;
			}
			else {
				apiKeyEncrypted = existing != null ? existing.apiKeyEncrypted() : null;
			}

			String encryptedPassword;
			if (!effectiveProvider.isSmtp()) {
				encryptedPassword = null;
			}
			else if (newEncryptedPassword != null) {
				encryptedPassword = newEncryptedPassword;
			}
			else if (clearPassword || providerChanged) {
				encryptedPassword = null;
			}
			else {
				encryptedPassword = existing != null ? existing.encryptedPassword() : null;
			}

			if (enabled && effectiveProvider.isHttpApi() && (apiKeyEncrypted == null || apiKeyEncrypted.isBlank())) {
				throw new IllegalArgumentException("API key is required when " + effectiveProvider.name() + " is enabled");
			}
			if (enabled && effectiveProvider == EmailProviderType.AMAZON_SES
					&& (encryptedPassword == null || encryptedPassword.isBlank())) {
				throw new IllegalArgumentException("SMTP password is required for Amazon SES");
			}

			RealmSmtpSettings toSave = new RealmSmtpSettings(
					realmId,
					enabled,
					effectiveProvider,
					prepared.region,
					prepared.domain,
					apiKeyEncrypted,
					prepared.host,
					prepared.port,
					prepared.username,
					encryptedPassword,
					prepared.fromAddress,
					prepared.fromName,
					prepared.starttlsEnabled,
					prepared.sslEnabled,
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
		return Optional.of(this.keyEncryptionService.decrypt(
				settings.encryptedPassword(),
				EncryptionContext.smtpPassword(settings.realmId())
		));
	}

	public Optional<String> decryptApiKey(RealmSmtpSettings settings) {
		if (settings == null || !settings.hasApiKey()) {
			return Optional.empty();
		}
		return Optional.of(this.keyEncryptionService.decrypt(
				settings.apiKeyEncrypted(),
				EncryptionContext.smtpApiKey(settings.realmId())
		));
	}

	public static boolean isValidEmail(String email) {
		if (email == null) {
			return false;
		}
		String trimmed = email.trim();
		return !trimmed.isEmpty()
				&& trimmed.length() <= MAX_EMAIL_LENGTH
				&& !containsControlChar(trimmed)
				&& EMAIL_PATTERN.matcher(trimmed).matches();
	}

	public static boolean isValidFromAddress(String value) {
		if (value == null || value.isBlank() || containsControlChar(value)) {
			return false;
		}
		if (isValidEmail(value)) {
			return true;
		}
		EmailTemplateRenderer.ParsedFromAddress parsed = EmailTemplateRenderer.parseFromHeader(value.trim());
		return parsed != null && isValidEmail(parsed.address());
	}

	public static String validateMailgunDomain(String rawDomain) {
		if (rawDomain == null || rawDomain.isBlank()) {
			throw new IllegalArgumentException("Mailgun sending domain is required");
		}
		String trimmed = rawDomain.trim().toLowerCase(Locale.ROOT);
		if (trimmed.length() > MAX_DOMAIN_LENGTH || !MAILGUN_DOMAIN_PATTERN.matcher(trimmed).matches()) {
			throw new IllegalArgumentException("Invalid Mailgun sending domain");
		}
		return trimmed;
	}

	public static String validateAwsRegion(String rawRegion) {
		if (rawRegion == null || rawRegion.isBlank()) {
			throw new IllegalArgumentException("AWS region is required for Amazon SES");
		}
		String trimmed = rawRegion.trim().toLowerCase(Locale.ROOT);
		if (!AWS_REGION_PATTERN.matcher(trimmed).matches()) {
			throw new IllegalArgumentException("Invalid AWS region for Amazon SES");
		}
		return trimmed;
	}

	private static String normalizeRegion(EmailProviderType provider, String rawRegion) {
		String trimmed = trimToNull(rawRegion);
		return switch (provider) {
			case SENDGRID -> trimmed != null ? trimmed.toLowerCase(Locale.ROOT) : "global";
			case MAILGUN -> trimmed != null ? trimmed.toLowerCase(Locale.ROOT) : "us";
			case AMAZON_SES -> trimmed != null ? trimmed.toLowerCase(Locale.ROOT) : null;
			default -> null;
		};
	}

	private static void rejectControlChars(String value, String fieldName) {
		if (containsControlChar(value)) {
			throw new IllegalArgumentException(fieldName + " must not contain line breaks or control characters");
		}
	}

	private static boolean containsControlChar(String value) {
		if (value == null) {
			return false;
		}
		for (int i = 0; i < value.length(); i++) {
			char c = value.charAt(i);
			if (c == '\r' || c == '\n' || c == '\0' || c < 0x20 || c == 0x7f) {
				return true;
			}
		}
		return false;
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
