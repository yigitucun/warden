package com.yigitucun.warden.idp.application;

import java.net.InetAddress;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.regex.Pattern;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderPreset;
import com.yigitucun.warden.idp.domain.IdentityProviderProtocol;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import com.yigitucun.warden.idp.infrastructure.IdentityProviderRepository;
import com.yigitucun.warden.jwk.application.EncryptionContext;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.outbound.OutboundUrlValidator;
import com.yigitucun.warden.realm.application.RealmService;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;
import com.yigitucun.warden.idp.infrastructure.IdpRuntimeHints;
import org.springframework.context.annotation.ImportRuntimeHints;

@ImportRuntimeHints(IdpRuntimeHints.class)
@Service
public class IdentityProviderService {

	public static final int MAX_ALIAS_LENGTH = 64;
	public static final int MAX_DISPLAY_NAME_LENGTH = 100;
	public static final int MAX_CLIENT_ID_LENGTH = 255;
	public static final int MAX_SCOPES_LENGTH = 500;
	public static final int MAX_URI_LENGTH = 512;
	public static final int MAX_ATTRIBUTE_LENGTH = 100;
	private static final Pattern ALIAS_PATTERN = Pattern.compile("^[a-z0-9]+(?:-[a-z0-9]+)*$");
	private static final long CACHE_MAX_SIZE = 2_000;
	private static final Duration CACHE_TTL = Duration.ofMinutes(2);
	private static final String CACHE_NAME = CacheInvalidationService.CACHE_IDP;

	private final IdentityProviderRepository repository;
	private final RealmService realmService;
	private final KeyEncryptionService keyEncryptionService;
	private final OutboundUrlValidator urlValidator;
	private final Clock clock;
	private final CacheInvalidationService cacheInvalidationService;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;
	private final AtomicLong cacheVersion = new AtomicLong();
	private final Cache<RealmProviderIdKey, IdentityProvider> providerByIdCache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.build();
	private final Cache<RealmAliasKey, IdentityProvider> providerByAliasCache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.build();
	private final Cache<UUID, List<IdentityProvider>> enabledByRealmCache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.build();

	@Autowired
	public IdentityProviderService(
			IdentityProviderRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager,
			@Value("${warden.idp.allow-insecure-targets:false}") boolean allowInsecureTargets,
			ObjectProvider<OutboundUrlValidator.DnsResolver> dnsResolverProvider
	) {
		this(
				repository,
				realmService,
				keyEncryptionService,
				new OutboundUrlValidator(
						allowInsecureTargets,
						resolveDnsResolver(dnsResolverProvider)
				),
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

	public IdentityProviderService(
			IdentityProviderRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(repository, realmService, keyEncryptionService, new OutboundUrlValidator(false), Clock.systemUTC(), cacheInvalidationService, transactionManager);
	}

	public IdentityProviderService(
			IdentityProviderRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			CacheInvalidationService cacheInvalidationService
	) {
		this(repository, realmService, keyEncryptionService, new OutboundUrlValidator(false), Clock.systemUTC(), cacheInvalidationService, null);
	}

	public IdentityProviderService(
			IdentityProviderRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService
	) {
		this(repository, realmService, keyEncryptionService, new OutboundUrlValidator(false), Clock.systemUTC(), CacheInvalidationService.noop(), null);
	}

	IdentityProviderService(
			IdentityProviderRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			Clock clock
	) {
		this(repository, realmService, keyEncryptionService, new OutboundUrlValidator(false), clock, CacheInvalidationService.noop(), null);
	}

	IdentityProviderService(
			IdentityProviderRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			Clock clock,
			CacheInvalidationService cacheInvalidationService
	) {
		this(repository, realmService, keyEncryptionService, new OutboundUrlValidator(false), clock, cacheInvalidationService, null);
	}

	IdentityProviderService(
			IdentityProviderRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			Clock clock,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(repository, realmService, keyEncryptionService, new OutboundUrlValidator(false), clock, cacheInvalidationService, transactionManager);
	}

	IdentityProviderService(
			IdentityProviderRepository repository,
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

	public List<IdentityProvider> findAllByRealm(UUID realmId) {
		requireRealmId(realmId);
		return executeRead(() -> this.repository.findAllByRealmId(realmId));
	}

	public long countByRealm(UUID realmId) {
		requireRealmId(realmId);
		return executeRead(() -> this.repository.countByRealmId(realmId));
	}

	public List<IdentityProvider> findEnabledByRealm(UUID realmId) {
		requireRealmId(realmId);
		if (CacheInvalidationService.isInWriteTransaction()) {
			return List.copyOf(this.repository.findEnabledByRealmId(realmId));
		}
		List<IdentityProvider> cached = this.enabledByRealmCache.getIfPresent(realmId);
		if (cached != null) {
			return cached;
		}
		long version = this.cacheVersion.get();
		List<IdentityProvider> loaded = List.copyOf(executeRead(() -> this.repository.findEnabledByRealmId(realmId)));
		if (this.cacheVersion.get() == version) {
			this.enabledByRealmCache.put(realmId, loaded);
		}
		return loaded;
	}

	public Optional<IdentityProvider> findById(UUID realmId, UUID id) {
		requireRealmId(realmId);
		if (id == null) {
			return Optional.empty();
		}
		if (CacheInvalidationService.isInWriteTransaction()) {
			return this.repository.findByRealmIdAndId(realmId, id);
		}
		RealmProviderIdKey key = new RealmProviderIdKey(realmId, id);
		IdentityProvider cached = this.providerByIdCache.getIfPresent(key);
		if (cached != null) {
			return Optional.of(cached);
		}
		long version = this.cacheVersion.get();
		Optional<IdentityProvider> loaded = executeRead(() -> this.repository.findByRealmIdAndId(realmId, id));
		if (loaded.isPresent() && this.cacheVersion.get() == version) {
			cache(loaded.get());
		}
		return loaded;
	}

	public IdentityProvider getById(UUID realmId, UUID id) {
		requireRealmId(realmId);
		requireProviderId(id);
		return findById(realmId, id)
				.orElseThrow(() -> new IdentityProviderNotFoundException("Identity provider not found: " + id));
	}

	public Optional<IdentityProvider> findByAlias(UUID realmId, String alias) {
		requireRealmId(realmId);
		if (alias == null || alias.isBlank()) {
			return Optional.empty();
		}
		String normalized = alias.trim().toLowerCase(Locale.ROOT);
		if (CacheInvalidationService.isInWriteTransaction()) {
			return this.repository.findByRealmIdAndAlias(realmId, normalized);
		}
		RealmAliasKey key = new RealmAliasKey(realmId, normalized);
		IdentityProvider cached = this.providerByAliasCache.getIfPresent(key);
		if (cached != null) {
			return Optional.of(cached);
		}
		long version = this.cacheVersion.get();
		Optional<IdentityProvider> loaded = executeRead(() -> this.repository.findByRealmIdAndAlias(realmId, normalized));
		if (loaded.isPresent() && this.cacheVersion.get() == version) {
			cache(loaded.get());
		}
		return loaded;
	}

	public IdentityProvider getByAlias(UUID realmId, String alias) {
		return findByAlias(realmId, alias)
				.orElseThrow(() -> new IdentityProviderNotFoundException("Identity provider not found: " + alias));
	}

	public IdentityProvider create(
			UUID realmId,
			IdentityProviderType providerType,
			String displayName,
			boolean enabled,
			String clientId,
			String rawClientSecret,
			String scopes,
			boolean autoCreateUsers
	) {
		if (providerType == null) {
			throw new IllegalArgumentException("Identity provider type is required");
		}
		IdentityProviderPreset preset = providerType.preset();
		return create(
				realmId,
				preset,
				preset.key(),
				displayName,
				enabled,
				clientId,
				rawClientSecret,
				preset.issuerUri(),
				preset.authorizationUri(),
				preset.tokenUri(),
				preset.userInfoUri(),
				preset.jwkSetUri(),
				scopes,
				preset.userIdAttribute(),
				preset.emailAttribute(),
				preset.nameAttribute(),
				autoCreateUsers
		);
	}

	public static final class PreparedIdentityProviderInput {

		private final IdentityProviderPreset preset;
		private final String alias;
		private final String displayName;
		private final String clientId;
		private final @Nullable String rawClientSecret;
		private final @Nullable String issuerUri;
		private final String authorizationUri;
		private final String tokenUri;
		private final String userInfoUri;
		private final @Nullable String jwkSetUri;
		private final String scopes;
		private final String userIdAttribute;
		private final String emailAttribute;
		private final String nameAttribute;

		PreparedIdentityProviderInput(
				IdentityProviderPreset preset,
				String alias,
				String displayName,
				String clientId,
				@Nullable String rawClientSecret,
				@Nullable String issuerUri,
				String authorizationUri,
				String tokenUri,
				String userInfoUri,
				@Nullable String jwkSetUri,
				String scopes,
				String userIdAttribute,
				String emailAttribute,
				String nameAttribute
		) {
			this.preset = preset;
			this.alias = alias;
			this.displayName = displayName;
			this.clientId = clientId;
			this.rawClientSecret = rawClientSecret;
			this.issuerUri = issuerUri;
			this.authorizationUri = authorizationUri;
			this.tokenUri = tokenUri;
			this.userInfoUri = userInfoUri;
			this.jwkSetUri = jwkSetUri;
			this.scopes = scopes;
			this.userIdAttribute = userIdAttribute;
			this.emailAttribute = emailAttribute;
			this.nameAttribute = nameAttribute;
		}

		public String alias() {
			return this.alias;
		}

	}

	/**
	 * Normalizes and validates identity provider attributes and runs all outbound URL/DNS SSRF checks
	 * strictly outside any database transaction.
	 */
	public PreparedIdentityProviderInput prepareInput(
			IdentityProviderPreset preset,
			@Nullable String alias,
			@Nullable String displayName,
			String clientId,
			@Nullable String rawClientSecret,
			@Nullable String issuerUri,
			@Nullable String authorizationUri,
			@Nullable String tokenUri,
			@Nullable String userInfoUri,
			@Nullable String jwkSetUri,
			@Nullable String scopes,
			@Nullable String userIdAttribute,
			@Nullable String emailAttribute,
			@Nullable String nameAttribute
	) {
		if (preset == null) {
			throw new IllegalArgumentException("Identity provider preset is required");
		}
		String normalizedAlias = normalizeAlias(alias, preset);
		String normalizedDisplayName = normalizeDisplayName(displayName, preset);
		String normalizedClientId = normalizeClientId(clientId);
		String normalizedIssuer = normalizeOptionalUri(issuerUri, preset.issuerUri(), "Issuer URI");
		String normalizedAuthUri = normalizeRequiredUri(authorizationUri, preset.authorizationUri(), "Authorization URI");
		String normalizedTokenUri = normalizeRequiredUri(tokenUri, preset.tokenUri(), "Token URI");
		String normalizedUserInfoUri = normalizeRequiredUri(userInfoUri, preset.userInfoUri(), "UserInfo URI");
		String normalizedJwkSetUri = normalizeOptionalUri(jwkSetUri, preset.jwkSetUri(), "JWKS URI");
		String normalizedScopes = normalizeScopes(scopes, preset);
		String normalizedUserIdAttr = normalizeAttribute(userIdAttribute, preset.userIdAttribute(), "User ID attribute");
		String normalizedEmailAttr = normalizeAttribute(emailAttribute, preset.emailAttribute(), "Email attribute");
		String normalizedNameAttr = normalizeAttribute(nameAttribute, preset.nameAttribute(), "Name attribute");
		return new PreparedIdentityProviderInput(
				preset,
				normalizedAlias,
				normalizedDisplayName,
				normalizedClientId,
				rawClientSecret,
				normalizedIssuer,
				normalizedAuthUri,
				normalizedTokenUri,
				normalizedUserInfoUri,
				normalizedJwkSetUri,
				normalizedScopes,
				normalizedUserIdAttr,
				normalizedEmailAttr,
				normalizedNameAttr
		);
	}

	public IdentityProvider create(
			UUID realmId,
			IdentityProviderPreset preset,
			String alias,
			String displayName,
			boolean enabled,
			String clientId,
			String rawClientSecret,
			String issuerUri,
			String authorizationUri,
			String tokenUri,
			String userInfoUri,
			String jwkSetUri,
			String scopes,
			String userIdAttribute,
			String emailAttribute,
			String nameAttribute,
			boolean autoCreateUsers
	) {
		requireRealmId(realmId);
		if (preset == null) {
			throw new IllegalArgumentException("Identity provider preset is required");
		}
		if (rawClientSecret == null || rawClientSecret.isBlank()) {
			throw new IllegalArgumentException("Client secret is required");
		}
		PreparedIdentityProviderInput prepared = prepareInput(
				preset,
				alias,
				displayName,
				clientId,
				rawClientSecret,
				issuerUri,
				authorizationUri,
				tokenUri,
				userInfoUri,
				jwkSetUri,
				scopes,
				userIdAttribute,
				emailAttribute,
				nameAttribute
		);
		return createPrepared(realmId, prepared, enabled, autoCreateUsers);
	}

	public IdentityProvider createPrepared(
			UUID realmId,
			PreparedIdentityProviderInput prepared,
			boolean enabled,
			boolean autoCreateUsers
	) {
		requireRealmId(realmId);
		if (prepared == null) {
			throw new IllegalArgumentException("Prepared identity provider input is required");
		}
		if (prepared.rawClientSecret == null || prepared.rawClientSecret.isBlank()) {
			throw new IllegalArgumentException("Client secret is required");
		}

		UUID providerId = UUID.randomUUID();
		String encryptedSecret = this.keyEncryptionService.encrypt(
				prepared.rawClientSecret,
				EncryptionContext.idpClientSecret(realmId, providerId)
		);

		return executeWrite(() -> {
			this.realmService.getById(realmId);

			if (!prepared.preset.isGeneric()) {
				boolean presetAlreadyConfigured = this.repository.findAllByRealmId(realmId).stream()
						.anyMatch(existing -> existing.providerType() == prepared.preset.providerType());
				if (presetAlreadyConfigured) {
					throw new IdentityProviderAlreadyExistsException(
							"Identity provider preset already configured for realm: " + prepared.preset.key());
				}
			}

			if (this.repository.findByRealmIdAndAlias(realmId, prepared.alias).isPresent()) {
				throw new IdentityProviderAlreadyExistsException(
						"Identity provider already configured for realm: " + prepared.alias);
			}

			Instant now = now();
			IdentityProviderProtocol protocol = prepared.preset.protocol();
			IdentityProvider toInsert = new IdentityProvider(
					providerId,
					realmId,
					prepared.preset.providerType(),
					prepared.preset.key(),
					protocol,
					prepared.alias,
					prepared.displayName,
					enabled,
					prepared.clientId,
					encryptedSecret,
					prepared.issuerUri,
					prepared.authorizationUri,
					prepared.tokenUri,
					prepared.userInfoUri,
					prepared.jwkSetUri,
					prepared.scopes,
					prepared.userIdAttribute,
					prepared.emailAttribute,
					prepared.nameAttribute,
					autoCreateUsers,
					now,
					now
			);
			try {
				IdentityProvider inserted = this.repository.insert(toInsert);
				evict(inserted);
				return inserted;
			}
			catch (DuplicateKeyException ex) {
				throw new IdentityProviderAlreadyExistsException(
						"Identity provider already configured for realm: " + prepared.alias, ex);
			}
		});
	}

	public IdentityProvider update(
			UUID realmId,
			UUID id,
			String displayName,
			String clientId,
			String rawClientSecret,
			String scopes,
			boolean autoCreateUsers
	) {
		requireRealmId(realmId);
		requireProviderId(id);
		IdentityProvider existing = getById(realmId, id);
		return update(
				realmId,
				id,
				displayName,
				clientId,
				rawClientSecret,
				existing.issuerUri(),
				existing.authorizationUri(),
				existing.tokenUri(),
				existing.userInfoUri(),
				existing.jwkSetUri(),
				scopes,
				existing.userIdAttribute(),
				existing.emailAttribute(),
				existing.nameAttribute(),
				autoCreateUsers
		);
	}

	public IdentityProvider update(
			UUID realmId,
			UUID id,
			String displayName,
			String clientId,
			String rawClientSecret,
			String issuerUri,
			String authorizationUri,
			String tokenUri,
			String userInfoUri,
			String jwkSetUri,
			String scopes,
			String userIdAttribute,
			String emailAttribute,
			String nameAttribute,
			boolean autoCreateUsers
	) {
		return update(
				realmId,
				id,
				displayName,
				clientId,
				rawClientSecret,
				issuerUri,
				authorizationUri,
				tokenUri,
				userInfoUri,
				jwkSetUri,
				scopes,
				userIdAttribute,
				emailAttribute,
				nameAttribute,
				autoCreateUsers,
				null,
				null
		);
	}

	public IdentityProvider update(
			UUID realmId,
			UUID id,
			String displayName,
			String clientId,
			@Nullable String rawClientSecret,
			@Nullable String issuerUri,
			@Nullable String authorizationUri,
			@Nullable String tokenUri,
			@Nullable String userInfoUri,
			@Nullable String jwkSetUri,
			@Nullable String scopes,
			@Nullable String userIdAttribute,
			@Nullable String emailAttribute,
			@Nullable String nameAttribute,
			boolean autoCreateUsers,
			@Nullable Boolean enabledOverride,
			@Nullable Consumer<IdentityProvider> postWriteAction
	) {
		requireRealmId(realmId);
		requireProviderId(id);
		// Short read outside write tx, then run all outbound URL/DNS SSRF checks before opening write tx.
		IdentityProvider snapshot = getById(realmId, id);
		PreparedIdentityProviderInput prepared = prepareInput(
				snapshot.preset(),
				snapshot.alias(),
				displayName,
				clientId,
				rawClientSecret,
				issuerUri,
				authorizationUri,
				tokenUri,
				userInfoUri,
				jwkSetUri,
				scopes,
				userIdAttribute,
				emailAttribute,
				nameAttribute
		);
		return updatePrepared(realmId, id, prepared, autoCreateUsers, enabledOverride, postWriteAction);
	}

	public IdentityProvider updatePrepared(
			UUID realmId,
			UUID id,
			PreparedIdentityProviderInput prepared,
			boolean autoCreateUsers,
			@Nullable Boolean enabledOverride,
			@Nullable Consumer<IdentityProvider> postWriteAction
	) {
		requireRealmId(realmId);
		requireProviderId(id);
		if (prepared == null) {
			throw new IllegalArgumentException("Prepared identity provider input is required");
		}
		String newlyEncryptedSecret = (prepared.rawClientSecret != null && !prepared.rawClientSecret.isEmpty())
				? this.keyEncryptionService.encrypt(
						prepared.rawClientSecret,
						EncryptionContext.idpClientSecret(realmId, id)
				)
				: null;

		return executeWrite(() -> {
			IdentityProvider existing = getById(realmId, id);
			String encryptedSecret = newlyEncryptedSecret != null
					? newlyEncryptedSecret
					: existing.encryptedClientSecret();
			boolean nextEnabled = enabledOverride != null ? enabledOverride : existing.enabled();

			IdentityProvider updated = new IdentityProvider(
					existing.id(),
					existing.realmId(),
					existing.providerType(),
					existing.presetKey(),
					existing.protocol(),
					existing.alias(),
					prepared.displayName,
					nextEnabled,
					prepared.clientId,
					encryptedSecret,
					prepared.issuerUri,
					prepared.authorizationUri,
					prepared.tokenUri,
					prepared.userInfoUri,
					prepared.jwkSetUri,
					prepared.scopes,
					prepared.userIdAttribute,
					prepared.emailAttribute,
					prepared.nameAttribute,
					autoCreateUsers,
					existing.createdAt(),
					now()
			);
			IdentityProvider saved = this.repository.update(updated);
			if (postWriteAction != null) {
				postWriteAction.accept(saved);
			}
			evict(saved);
			return saved;
		});
	}

	public IdentityProvider setEnabled(UUID realmId, UUID id, boolean enabled) {
		requireRealmId(realmId);
		requireProviderId(id);
		return executeWrite(() -> {
			IdentityProvider existing = getById(realmId, id);
			if (existing.enabled() == enabled) {
				return existing;
			}
			IdentityProvider saved = this.repository.update(existing.withEnabled(enabled, now()));
			evict(saved);
			return saved;
		});
	}

	public void delete(UUID realmId, UUID id) {
		requireRealmId(realmId);
		requireProviderId(id);
		executeWrite(() -> {
			IdentityProvider existing = getById(realmId, id);
			this.repository.deleteByRealmIdAndId(realmId, existing.id());
			evict(existing);
			return null;
		});
	}

	public void clearCache() {
		this.cacheVersion.incrementAndGet();
		this.providerByIdCache.invalidateAll();
		this.providerByAliasCache.invalidateAll();
		this.enabledByRealmCache.invalidateAll();
	}

	private void cache(IdentityProvider provider) {
		this.providerByIdCache.put(new RealmProviderIdKey(provider.realmId(), provider.id()), provider);
		this.providerByAliasCache.put(new RealmAliasKey(provider.realmId(), provider.alias()), provider);
	}

	private void evict(IdentityProvider provider) {
		UUID realmId = provider.realmId();
		UUID id = provider.id();
		String alias = provider.alias();
		this.cacheInvalidationService.publish(CACHE_NAME, realmId + "/" + id + "/" + alias);
		CacheInvalidationService.runAfterCommit(() -> {
			this.cacheVersion.incrementAndGet();
			this.providerByIdCache.invalidate(new RealmProviderIdKey(realmId, id));
			this.providerByAliasCache.invalidate(new RealmAliasKey(realmId, alias));
			this.enabledByRealmCache.invalidate(realmId);
		});
	}

	private void handleRemoteInvalidation(String key) {
		if (CacheInvalidationPayload.WILDCARD.equals(key)) {
			clearCache();
			return;
		}
		int firstSep = key.indexOf('/');
		if (firstSep <= 0) {
			return;
		}
		int secondSep = key.indexOf('/', firstSep + 1);
		if (secondSep <= firstSep + 1 || secondSep >= key.length() - 1) {
			return;
		}
		try {
			UUID realmId = UUID.fromString(key.substring(0, firstSep));
			UUID id = UUID.fromString(key.substring(firstSep + 1, secondSep));
			String alias = key.substring(secondSep + 1);
			this.cacheVersion.incrementAndGet();
			this.providerByIdCache.invalidate(new RealmProviderIdKey(realmId, id));
			this.providerByAliasCache.invalidate(new RealmAliasKey(realmId, alias));
			this.enabledByRealmCache.invalidate(realmId);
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

	private record RealmProviderIdKey(UUID realmId, UUID id) {
	}

	private record RealmAliasKey(UUID realmId, String alias) {
	}

	public String decryptClientSecret(IdentityProvider provider) {
		if (provider == null || !provider.hasClientSecret()) {
			throw new IllegalArgumentException("Identity provider has no client secret configured");
		}
		return this.keyEncryptionService.decrypt(
				provider.encryptedClientSecret(),
				EncryptionContext.idpClientSecret(provider.realmId(), provider.id())
		);
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static String normalizeAlias(String alias, IdentityProviderPreset preset) {
		String raw = (alias == null || alias.isBlank()) ? preset.key() : alias.trim().toLowerCase(Locale.ROOT);
		if (raw.length() > MAX_ALIAS_LENGTH || !ALIAS_PATTERN.matcher(raw).matches()) {
			throw new IllegalArgumentException(
					"Alias must contain only lowercase letters, digits, and single hyphens (max " + MAX_ALIAS_LENGTH + " chars)");
		}
		return raw;
	}

	private static String normalizeDisplayName(String displayName, IdentityProviderPreset preset) {
		if (displayName == null || displayName.isBlank()) {
			return preset.defaultDisplayName();
		}
		String trimmed = displayName.trim();
		if (trimmed.length() > MAX_DISPLAY_NAME_LENGTH) {
			throw new IllegalArgumentException("Display name must not exceed " + MAX_DISPLAY_NAME_LENGTH + " characters");
		}
		return trimmed;
	}

	private static String normalizeClientId(String clientId) {
		if (clientId == null || clientId.isBlank()) {
			throw new IllegalArgumentException("Client ID is required");
		}
		String trimmed = clientId.trim();
		if (trimmed.length() > MAX_CLIENT_ID_LENGTH) {
			throw new IllegalArgumentException("Client ID must not exceed " + MAX_CLIENT_ID_LENGTH + " characters");
		}
		return trimmed;
	}

	private String normalizeRequiredUri(String value, String defaultValue, String fieldName) {
		String candidate = (value == null || value.isBlank()) ? defaultValue : value.trim();
		if (candidate == null || candidate.isBlank()) {
			throw new IllegalArgumentException(fieldName + " is required");
		}
		return validateHttpUri(candidate, fieldName);
	}

	private String normalizeOptionalUri(String value, String defaultValue, String fieldName) {
		if (value == null || value.isBlank()) {
			return defaultValue;
		}
		return validateHttpUri(value.trim(), fieldName);
	}

	private String validateHttpUri(String uriStr, String fieldName) {
		return this.urlValidator.validateForSave(uriStr, fieldName, MAX_URI_LENGTH);
	}

	private static String normalizeScopes(String scopes, IdentityProviderPreset preset) {
		if (scopes == null || scopes.isBlank()) {
			return preset.defaultScopes();
		}
		String collapsed = String.join(" ", scopes.trim().split("[\\s,]+"));
		if (collapsed.isEmpty()) {
			return preset.defaultScopes();
		}
		if (collapsed.length() > MAX_SCOPES_LENGTH) {
			throw new IllegalArgumentException("Scopes must not exceed " + MAX_SCOPES_LENGTH + " characters");
		}
		return collapsed;
	}

	private static String normalizeAttribute(String value, String fallback, String fieldName) {
		String resolved = (value == null || value.isBlank()) ? fallback : value.trim();
		if (resolved == null || resolved.isBlank()) {
			throw new IllegalArgumentException(fieldName + " is required");
		}
		if (resolved.length() > MAX_ATTRIBUTE_LENGTH) {
			throw new IllegalArgumentException(fieldName + " must not exceed " + MAX_ATTRIBUTE_LENGTH + " characters");
		}
		return resolved;
	}

	private static void requireRealmId(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
	}

	private static void requireProviderId(UUID providerId) {
		if (providerId == null) {
			throw new IllegalArgumentException("Identity provider ID must not be null");
		}
	}

}
