package com.yigitucun.warden.client.application;

import java.net.URI;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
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
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.infrastructure.OAuth2ClientQueryRepository;
import com.yigitucun.warden.client.infrastructure.OAuth2ClientRepository;
import com.yigitucun.warden.credential.application.Sha256SecretPasswordEncoder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class OAuth2ClientService {

	public static final String AUTH_METHOD_NONE = "none";
	public static final String AUTH_METHOD_CLIENT_SECRET_BASIC = "client_secret_basic";
	public static final String AUTH_METHOD_CLIENT_SECRET_POST = "client_secret_post";

	public static final String GRANT_TYPE_AUTHORIZATION_CODE = "authorization_code";
	public static final String GRANT_TYPE_REFRESH_TOKEN = "refresh_token";
	public static final String GRANT_TYPE_CLIENT_CREDENTIALS = "client_credentials";
	public static final String GRANT_TYPE_DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code";

	private static final Set<String> SUPPORTED_AUTH_METHODS = Set.of(
			AUTH_METHOD_NONE,
			AUTH_METHOD_CLIENT_SECRET_BASIC,
			AUTH_METHOD_CLIENT_SECRET_POST
	);
	private static final Set<String> SUPPORTED_GRANT_TYPES = Set.of(
			GRANT_TYPE_AUTHORIZATION_CODE,
			GRANT_TYPE_REFRESH_TOKEN,
			GRANT_TYPE_CLIENT_CREDENTIALS,
			GRANT_TYPE_DEVICE_CODE
	);
	private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]", "::1");

	public static final int DEFAULT_PAGE_SIZE = 25;
	private static final int MAX_PAGE_SIZE = 100;
	private static final int MAX_CLIENT_ID_LENGTH = 128;
	private static final int MAX_CLIENT_NAME_LENGTH = 255;
	private static final int SECRET_BYTE_LENGTH = 32;
	private static final Pattern CLIENT_ID_PATTERN = Pattern.compile("^[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?$");
	private static final Pattern SCOPE_PATTERN = Pattern.compile("^[a-zA-Z0-9._:/-]+$");
	private static final long CACHE_MAX_SIZE = 2_000;
	private static final long KNOWN_CLIENT_IDS_CACHE_MAX_SIZE = 500;
	private static final int KNOWN_CLIENT_IDS_SET_LIMIT = 1_000;
	private static final Duration CACHE_TTL = Duration.ofMinutes(2);
	private static final String CACHE_NAME = "oauth2-client";

	private final OAuth2ClientRepository clientRepository;
	private final OAuth2ClientQueryRepository clientQueryRepository;
	private final PasswordEncoder passwordEncoder;
	private final Clock clock;
	private final SecureRandom secureRandom;
	private final CacheInvalidationService cacheInvalidationService;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;
	private final AtomicLong cacheVersion = new AtomicLong();
	private final Cache<RealmRecordIdKey, OAuth2Client> clientByIdCache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.build();
	private final Cache<RealmClientIdKey, OAuth2Client> clientByClientIdCache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.build();
	private final Cache<UUID, Optional<Set<String>>> knownClientIdsByRealmCache = Caffeine.newBuilder()
			.maximumSize(KNOWN_CLIENT_IDS_CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.build();

	@Autowired
	public OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			OAuth2ClientQueryRepository clientQueryRepository,
			PasswordEncoder passwordEncoder,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(clientRepository, clientQueryRepository, passwordEncoder, Clock.systemUTC(), new SecureRandom(), cacheInvalidationService, transactionManager);
	}

	public OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			PasswordEncoder passwordEncoder,
			CacheInvalidationService cacheInvalidationService
	) {
		this(clientRepository, null, passwordEncoder, Clock.systemUTC(), new SecureRandom(), cacheInvalidationService, null);
	}

	public OAuth2ClientService(OAuth2ClientRepository clientRepository, PasswordEncoder passwordEncoder) {
		this(clientRepository, null, passwordEncoder, Clock.systemUTC(), new SecureRandom(), CacheInvalidationService.noop(), null);
	}

	OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			PasswordEncoder passwordEncoder,
			Clock clock,
			SecureRandom secureRandom
	) {
		this(clientRepository, null, passwordEncoder, clock, secureRandom, CacheInvalidationService.noop(), null);
	}

	OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			PasswordEncoder passwordEncoder,
			Clock clock,
			SecureRandom secureRandom,
			CacheInvalidationService cacheInvalidationService
	) {
		this(clientRepository, null, passwordEncoder, clock, secureRandom, cacheInvalidationService, null);
	}

	OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			PasswordEncoder passwordEncoder,
			Clock clock,
			SecureRandom secureRandom,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(clientRepository, null, passwordEncoder, clock, secureRandom, cacheInvalidationService, transactionManager);
	}

	OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			OAuth2ClientQueryRepository clientQueryRepository,
			PasswordEncoder passwordEncoder,
			Clock clock,
			SecureRandom secureRandom,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this.clientRepository = clientRepository;
		this.clientQueryRepository = clientQueryRepository;
		this.passwordEncoder = passwordEncoder;
		this.clock = clock;
		this.secureRandom = secureRandom;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
		this.cacheInvalidationService.register(CACHE_NAME, this::handleRemoteInvalidation);
	}

	public OAuth2ClientWithSecret create(UUID realmId, String clientId, OAuth2ClientSettings settings) {
		return createWithSecret(realmId, clientId, settings, null);
	}

	public OAuth2ClientWithSecret createWithSecret(
			UUID realmId,
			String clientId,
			OAuth2ClientSettings settings,
			String rawClientSecret
	) {
		requireRealmId(realmId);
		String normalizedClientId = normalizeClientId(clientId);
		ValidatedSettings validated = validateSettings(settings);

		boolean hasExplicitSecret = rawClientSecret != null && !rawClientSecret.isBlank();
		if (validated.isPublic() && hasExplicitSecret) {
			throw new IllegalArgumentException("Public clients must not specify a client secret");
		}

		boolean alreadyExists = CacheInvalidationService.isInWriteTransaction()
				? clientRepository.existsByRealmIdAndClientId(realmId, normalizedClientId)
				: executeRead(() -> clientRepository.existsByRealmIdAndClientId(realmId, normalizedClientId));
		if (alreadyExists) {
			throw new OAuth2ClientAlreadyExistsException("OAuth2 client already exists with clientId: " + normalizedClientId);
		}

		String rawSecret;
		String secretHash;
		if (validated.isPublic()) {
			rawSecret = null;
			secretHash = null;
		}
		else if (hasExplicitSecret) {
			// Caller/import-supplied secrets may have lower entropy; keep Argon2 hashing.
			rawSecret = rawClientSecret;
			secretHash = passwordEncoder.encode(rawSecret);
		}
		else {
			// Server-generated 256-bit CSPRNG secrets use fast constant-time SHA-256 hashing.
			rawSecret = generateClientSecret();
			secretHash = Sha256SecretPasswordEncoder.encodePrefixed(rawSecret);
		}

		return executeWrite(() -> {
			try {
				OAuth2Client saved = clientRepository.save(OAuth2Client.create(
						realmId,
						normalizedClientId,
						secretHash,
						validated.clientName(),
						validated.authenticationMethods(),
						validated.grantTypes(),
						validated.redirectUris(),
						validated.postLogoutRedirectUris(),
						validated.scopes(),
						validated.requirePkce(),
						validated.requireConsent(),
						validated.includeGroupsClaim(),
						validated.accessTokenTtlSeconds(),
						validated.refreshTokenTtlSeconds(),
						now()
				));
				evict(saved);
				return new OAuth2ClientWithSecret(saved, rawSecret);
			}
			catch (DuplicateKeyException ex) {
				throw new OAuth2ClientAlreadyExistsException(
						"OAuth2 client already exists with clientId: " + normalizedClientId, ex);
			}
		});
	}

	public OAuth2Client update(UUID realmId, UUID id, OAuth2ClientSettings settings) {
		return update(realmId, id, settings, null);
	}

	public OAuth2Client update(UUID realmId, UUID id, OAuth2ClientSettings settings, String rawClientSecret) {
		requireRealmId(realmId);
		requireId(id);
		ValidatedSettings validated = validateSettings(settings);

		boolean hasExplicitSecret = rawClientSecret != null && !rawClientSecret.isBlank();
		if (validated.isPublic() && hasExplicitSecret) {
			throw new IllegalArgumentException("Public clients must not specify a client secret");
		}
		String explicitSecretHash = hasExplicitSecret ? passwordEncoder.encode(rawClientSecret) : null;

		return executeWrite(() -> {
			OAuth2Client existing = getById(realmId, id);
			String secretHash;
			if (validated.isPublic()) {
				secretHash = null;
			}
			else if (explicitSecretHash != null) {
				secretHash = explicitSecretHash;
			}
			else if (existing.clientSecretHash() != null) {
				secretHash = existing.clientSecretHash();
			}
			else {
				throw new IllegalArgumentException(
						"Cannot switch a public client to confidential authentication without a client secret");
			}

			OAuth2Client updated = clientRepository.save(existing.withSettings(
					validated.clientName(),
					secretHash,
					validated.authenticationMethods(),
					validated.grantTypes(),
					validated.redirectUris(),
					validated.postLogoutRedirectUris(),
					validated.scopes(),
					validated.requirePkce(),
					validated.requireConsent(),
					validated.includeGroupsClaim(),
					validated.accessTokenTtlSeconds(),
					validated.refreshTokenTtlSeconds(),
					now()
			));
			evict(updated);
			return updated;
		});
	}

	public OAuth2ClientWithSecret rotateSecret(UUID realmId, UUID id) {
		requireRealmId(realmId);
		requireId(id);
		OAuth2Client preCheck = getById(realmId, id);
		if (preCheck.isPublic()) {
			throw new IllegalArgumentException("Cannot rotate client secret for a public client");
		}

		String rawSecret = generateClientSecret();
		String secretHash = Sha256SecretPasswordEncoder.encodePrefixed(rawSecret);

		return executeWrite(() -> {
			OAuth2Client existing = getById(realmId, id);
			if (existing.isPublic()) {
				throw new IllegalArgumentException("Cannot rotate client secret for a public client");
			}
			OAuth2Client updated = clientRepository.save(existing.withClientSecretHash(secretHash, now()));
			evict(updated);
			return new OAuth2ClientWithSecret(updated, rawSecret);
		});
	}

	public boolean verifySecret(UUID realmId, UUID id, String rawSecret) {
		requireRealmId(realmId);
		if (id == null || rawSecret == null || rawSecret.isEmpty()) {
			return false;
		}
		Optional<OAuth2Client> loaded = CacheInvalidationService.isInWriteTransaction()
				? clientRepository.findByRealmIdAndId(realmId, id)
				: executeRead(() -> clientRepository.findByRealmIdAndId(realmId, id));
		return loaded
				.filter(client -> client.clientSecretHash() != null)
				.map(client -> passwordEncoder.matches(rawSecret, client.clientSecretHash()))
				.orElse(false);
	}

	public OAuth2Client setEnabled(UUID realmId, UUID id, boolean enabled) {
		requireRealmId(realmId);
		requireId(id);
		return executeWrite(() -> {
			OAuth2Client existing = getById(realmId, id);
			if (existing.enabled() == enabled) {
				return existing;
			}
			OAuth2Client updated = clientRepository.save(existing.withEnabled(enabled, now()));
			evict(updated);
			return updated;
		});
	}

	public void delete(UUID realmId, UUID id) {
		requireRealmId(realmId);
		requireId(id);
		executeWrite(() -> {
			OAuth2Client existing = getById(realmId, id);
			clientRepository.deleteByRealmIdAndId(realmId, existing.id());
			evict(existing);
			return null;
		});
	}

	public Optional<OAuth2Client> findById(UUID realmId, UUID id) {
		requireRealmId(realmId);
		if (id == null) {
			return Optional.empty();
		}
		if (CacheInvalidationService.isInWriteTransaction()) {
			return clientRepository.findByRealmIdAndId(realmId, id);
		}
		RealmRecordIdKey key = new RealmRecordIdKey(realmId, id);
		OAuth2Client cached = this.clientByIdCache.getIfPresent(key);
		if (cached != null) {
			return Optional.of(cached);
		}
		long version = this.cacheVersion.get();
		Optional<OAuth2Client> loaded = executeRead(() -> clientRepository.findByRealmIdAndId(realmId, id));
		if (loaded.isPresent() && this.cacheVersion.get() == version) {
			cache(loaded.get());
		}
		return loaded;
	}

	public OAuth2Client getById(UUID realmId, UUID id) {
		requireRealmId(realmId);
		requireId(id);
		return findById(realmId, id)
				.orElseThrow(() -> new OAuth2ClientNotFoundException("OAuth2 client not found: " + id));
	}

	public Optional<OAuth2Client> findByClientId(UUID realmId, String clientId) {
		requireRealmId(realmId);
		if (clientId == null || clientId.isBlank()) {
			return Optional.empty();
		}
		String trimmed = clientId.trim();
		if (CacheInvalidationService.isInWriteTransaction()) {
			return clientRepository.findByRealmIdAndClientId(realmId, trimmed);
		}
		RealmClientIdKey key = new RealmClientIdKey(realmId, trimmed);
		OAuth2Client cached = this.clientByClientIdCache.getIfPresent(key);
		if (cached != null) {
			return Optional.of(cached);
		}
		long version = this.cacheVersion.get();
		Optional<OAuth2Client> loaded = executeRead(() -> clientRepository.findByRealmIdAndClientId(realmId, trimmed));
		if (loaded.isPresent() && this.cacheVersion.get() == version) {
			cache(loaded.get());
		}
		return loaded;
	}

	public List<OAuth2Client> findAllByRealm(UUID realmId) {
		requireRealmId(realmId);
		return executeRead(() -> clientRepository.findAllByRealmIdOrderByClientIdAsc(realmId));
	}

	public OAuth2ClientPage findPageByRealm(UUID realmId, String searchQuery, int page, int pageSize) {
		requireRealmId(realmId);
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();
		return executeRead(() -> {
			long totalItems = this.clientQueryRepository.countByRealm(realmId, normalizedQuery);
			int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
			int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
			List<OAuth2Client> items = totalItems == 0
					? List.of()
					: this.clientQueryRepository.findPageByRealm(
							realmId,
							normalizedQuery,
							safeSize,
							effectivePage * safeSize
					);
			return new OAuth2ClientPage(items, effectivePage, safeSize, totalItems, totalPages);
		});
	}

	public boolean isKnownClientId(UUID realmId, String clientId) {
		if (realmId == null || clientId == null || clientId.isBlank()) {
			return false;
		}
		String trimmed = clientId.trim();
		if (trimmed.length() > MAX_CLIENT_ID_LENGTH || !CLIENT_ID_PATTERN.matcher(trimmed).matches()) {
			return false;
		}
		if (this.clientByClientIdCache.getIfPresent(new RealmClientIdKey(realmId, trimmed)) != null) {
			return true;
		}
		if (CacheInvalidationService.isInWriteTransaction()) {
			return this.clientRepository.existsByRealmIdAndClientId(realmId, trimmed);
		}
		Optional<Set<String>> knownSet = this.knownClientIdsByRealmCache.getIfPresent(realmId);
		if (knownSet == null) {
			if (this.clientQueryRepository == null) {
				return executeRead(() -> this.clientRepository.existsByRealmIdAndClientId(realmId, trimmed));
			}
			long version = this.cacheVersion.get();
			List<String> clientIds = executeRead(
					() -> this.clientQueryRepository.findClientIdsByRealm(realmId, KNOWN_CLIENT_IDS_SET_LIMIT + 1));
			knownSet = clientIds.size() <= KNOWN_CLIENT_IDS_SET_LIMIT
					? Optional.of(Set.copyOf(clientIds))
					: Optional.empty();
			if (this.cacheVersion.get() == version) {
				this.knownClientIdsByRealmCache.put(realmId, knownSet);
			}
		}
		if (knownSet.isPresent()) {
			return knownSet.get().contains(trimmed);
		}
		return executeRead(() -> this.clientRepository.existsByRealmIdAndClientId(realmId, trimmed));
	}

	public long countByRealm(UUID realmId) {
		requireRealmId(realmId);
		return executeRead(() -> clientRepository.countByRealmId(realmId));
	}

	public void clearCache() {
		this.cacheVersion.incrementAndGet();
		this.clientByIdCache.invalidateAll();
		this.clientByClientIdCache.invalidateAll();
		this.knownClientIdsByRealmCache.invalidateAll();
	}

	private void cache(OAuth2Client client) {
		this.clientByIdCache.put(new RealmRecordIdKey(client.realmId(), client.id()), client);
		this.clientByClientIdCache.put(new RealmClientIdKey(client.realmId(), client.clientId()), client);
	}

	private void evict(OAuth2Client client) {
		UUID realmId = client.realmId();
		UUID id = client.id();
		String clientId = client.clientId();
		this.cacheInvalidationService.publish(CACHE_NAME, realmId + "/" + id + "/" + clientId);
		CacheInvalidationService.runAfterCommit(() -> {
			this.cacheVersion.incrementAndGet();
			this.clientByIdCache.invalidate(new RealmRecordIdKey(realmId, id));
			this.clientByClientIdCache.invalidate(new RealmClientIdKey(realmId, clientId));
			this.knownClientIdsByRealmCache.invalidate(realmId);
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
			String clientId = key.substring(secondSep + 1);
			this.cacheVersion.incrementAndGet();
			this.clientByIdCache.invalidate(new RealmRecordIdKey(realmId, id));
			this.clientByClientIdCache.invalidate(new RealmClientIdKey(realmId, clientId));
			this.knownClientIdsByRealmCache.invalidate(realmId);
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

	private record RealmRecordIdKey(UUID realmId, UUID id) {
	}

	private record RealmClientIdKey(UUID realmId, String clientId) {
	}

	private String generateClientSecret() {
		byte[] bytes = new byte[SECRET_BYTE_LENGTH];
		secureRandom.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	private Instant now() {
		return Instant.now(clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static void requireRealmId(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
	}

	private static void requireId(UUID id) {
		if (id == null) {
			throw new IllegalArgumentException("Client record ID must not be null");
		}
	}

	private static String normalizeClientId(String clientId) {
		if (clientId == null || clientId.isBlank()) {
			throw new IllegalArgumentException("Client ID must not be blank");
		}
		String trimmed = clientId.trim();
		if (trimmed.length() > MAX_CLIENT_ID_LENGTH || !CLIENT_ID_PATTERN.matcher(trimmed).matches()) {
			throw new IllegalArgumentException(
					"Client ID must be 1 to 128 characters and contain only letters, digits, dots, underscores, or hyphens");
		}
		return trimmed;
	}

	private static ValidatedSettings validateSettings(OAuth2ClientSettings settings) {
		if (settings == null) {
			throw new IllegalArgumentException("Client settings must not be null");
		}
		String clientName = normalizeClientName(settings.clientName());
		List<String> authMethods = normalizeAuthenticationMethods(settings.authenticationMethods());
		boolean isPublic = authMethods.contains(AUTH_METHOD_NONE);
		List<String> grantTypes = normalizeGrantTypes(settings.grantTypes(), isPublic);
		List<String> redirectUris = normalizeRedirectUris(settings.redirectUris(), "Redirect URI");
		List<String> postLogoutRedirectUris = normalizeRedirectUris(
				settings.postLogoutRedirectUris(), "Post-logout redirect URI");
		List<String> scopes = normalizeScopes(settings.scopes());

		if (isPublic && !settings.requirePkce()) {
			throw new IllegalArgumentException("Public clients must require PKCE");
		}
		if (grantTypes.contains(GRANT_TYPE_AUTHORIZATION_CODE) && redirectUris.isEmpty()) {
			throw new IllegalArgumentException("At least one redirect URI is required for authorization_code grant type");
		}
		if (settings.accessTokenTtlSeconds() <= 0) {
			throw new IllegalArgumentException("Access token TTL must be positive");
		}
		if (settings.refreshTokenTtlSeconds() <= 0) {
			throw new IllegalArgumentException("Refresh token TTL must be positive");
		}

		return new ValidatedSettings(
				clientName,
				authMethods,
				grantTypes,
				redirectUris,
				postLogoutRedirectUris,
				scopes,
				settings.requirePkce(),
				settings.requireConsent(),
				settings.includeGroupsClaim(),
				settings.accessTokenTtlSeconds(),
				settings.refreshTokenTtlSeconds(),
				isPublic
		);
	}

	private static String normalizeClientName(String clientName) {
		if (clientName == null || clientName.isBlank()) {
			throw new IllegalArgumentException("Client name must not be blank");
		}
		String trimmed = clientName.trim();
		if (trimmed.length() > MAX_CLIENT_NAME_LENGTH) {
			throw new IllegalArgumentException("Client name must not exceed " + MAX_CLIENT_NAME_LENGTH + " characters");
		}
		return trimmed;
	}

	private static List<String> normalizeAuthenticationMethods(List<String> methods) {
		if (methods == null || methods.isEmpty()) {
			throw new IllegalArgumentException("At least one authentication method is required");
		}
		LinkedHashSet<String> normalized = new LinkedHashSet<>();
		for (String method : methods) {
			if (method == null || method.isBlank()) {
				throw new IllegalArgumentException("Authentication method must not be blank");
			}
			String trimmed = method.trim().toLowerCase(Locale.ROOT);
			if (!SUPPORTED_AUTH_METHODS.contains(trimmed)) {
				throw new IllegalArgumentException("Unsupported authentication method: " + trimmed);
			}
			normalized.add(trimmed);
		}
		if (normalized.contains(AUTH_METHOD_NONE) && normalized.size() > 1) {
			throw new IllegalArgumentException("Public authentication method 'none' cannot be combined with confidential methods");
		}
		return List.copyOf(normalized);
	}

	private static List<String> normalizeGrantTypes(List<String> grantTypes, boolean isPublic) {
		if (grantTypes == null || grantTypes.isEmpty()) {
			throw new IllegalArgumentException("At least one grant type is required");
		}
		LinkedHashSet<String> normalized = new LinkedHashSet<>();
		for (String grantType : grantTypes) {
			if (grantType == null || grantType.isBlank()) {
				throw new IllegalArgumentException("Grant type must not be blank");
			}
			String trimmed = grantType.trim().toLowerCase(Locale.ROOT);
			if (!SUPPORTED_GRANT_TYPES.contains(trimmed)) {
				throw new IllegalArgumentException("Unsupported grant type: " + trimmed);
			}
			normalized.add(trimmed);
		}
		if (isPublic && normalized.contains(GRANT_TYPE_CLIENT_CREDENTIALS)) {
			throw new IllegalArgumentException("Public clients cannot use client_credentials grant type");
		}
		return List.copyOf(normalized);
	}

	private static List<String> normalizeRedirectUris(List<String> uris, String fieldName) {
		if (uris == null || uris.isEmpty()) {
			return List.of();
		}
		LinkedHashSet<String> normalized = new LinkedHashSet<>();
		for (String rawUri : uris) {
			normalized.add(validateRedirectUri(rawUri, fieldName));
		}
		return List.copyOf(normalized);
	}

	private static String validateRedirectUri(String rawUri, String fieldName) {
		if (rawUri == null || rawUri.isBlank()) {
			throw new IllegalArgumentException(fieldName + " must not be blank");
		}
		String trimmed = rawUri.trim();
		if (trimmed.contains("*")) {
			throw new IllegalArgumentException(fieldName + " must not contain wildcards: " + trimmed);
		}
		URI uri;
		try {
			uri = URI.create(trimmed);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException(fieldName + " is not a valid URI: " + trimmed, ex);
		}
		if (!uri.isAbsolute()) {
			throw new IllegalArgumentException(fieldName + " must be an absolute URI: " + trimmed);
		}
		if (uri.getRawFragment() != null) {
			throw new IllegalArgumentException(fieldName + " must not contain a fragment: " + trimmed);
		}
		if (uri.getRawUserInfo() != null) {
			throw new IllegalArgumentException(fieldName + " must not contain user info: " + trimmed);
		}
		String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
		String host = uri.getHost();
		if (host == null || host.isBlank()) {
			throw new IllegalArgumentException(fieldName + " must include a valid host: " + trimmed);
		}
		if ("https".equals(scheme)) {
			return trimmed;
		}
		if ("http".equals(scheme) && LOOPBACK_HOSTS.contains(host.toLowerCase(Locale.ROOT))) {
			return trimmed;
		}
		throw new IllegalArgumentException(
				fieldName + " must use https or http loopback (localhost, 127.0.0.1, [::1]): " + trimmed);
	}

	private static List<String> normalizeScopes(List<String> scopes) {
		if (scopes == null || scopes.isEmpty()) {
			return List.of();
		}
		LinkedHashSet<String> normalized = new LinkedHashSet<>();
		for (String scope : scopes) {
			if (scope == null || scope.isBlank()) {
				throw new IllegalArgumentException("Scope must not be blank");
			}
			String trimmed = scope.trim();
			if (!SCOPE_PATTERN.matcher(trimmed).matches()) {
				throw new IllegalArgumentException("Invalid scope value: " + trimmed);
			}
			normalized.add(trimmed);
		}
		return List.copyOf(normalized);
	}

	private record ValidatedSettings(
			String clientName,
			List<String> authenticationMethods,
			List<String> grantTypes,
			List<String> redirectUris,
			List<String> postLogoutRedirectUris,
			List<String> scopes,
			boolean requirePkce,
			boolean requireConsent,
			boolean includeGroupsClaim,
			int accessTokenTtlSeconds,
			int refreshTokenTtlSeconds,
			boolean isPublic
	) {
	}

}
