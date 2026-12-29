package com.yigitucun.warden.client.application;

import java.net.InetAddress;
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

import javax.security.auth.x500.X500Principal;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.domain.OAuth2ClientCredential;
import com.yigitucun.warden.client.domain.OAuth2ClientCredentialType;
import com.yigitucun.warden.client.infrastructure.OAuth2ClientCredentialRepository;
import com.yigitucun.warden.client.infrastructure.OAuth2ClientQueryRepository;
import com.yigitucun.warden.client.infrastructure.OAuth2ClientRepository;
import com.yigitucun.warden.credential.application.Sha256SecretPasswordEncoder;
import com.yigitucun.warden.outbound.OutboundUrlValidator;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class OAuth2ClientService {

	public static final String AUTH_METHOD_NONE = OAuth2Client.AUTH_METHOD_NONE;
	public static final String AUTH_METHOD_CLIENT_SECRET_BASIC = OAuth2Client.AUTH_METHOD_CLIENT_SECRET_BASIC;
	public static final String AUTH_METHOD_CLIENT_SECRET_POST = OAuth2Client.AUTH_METHOD_CLIENT_SECRET_POST;
	public static final String AUTH_METHOD_PRIVATE_KEY_JWT = OAuth2Client.AUTH_METHOD_PRIVATE_KEY_JWT;
	public static final String AUTH_METHOD_TLS_CLIENT_AUTH = OAuth2Client.AUTH_METHOD_TLS_CLIENT_AUTH;
	public static final String AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH = OAuth2Client.AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH;

	public static final String GRANT_TYPE_AUTHORIZATION_CODE = "authorization_code";
	public static final String GRANT_TYPE_REFRESH_TOKEN = "refresh_token";
	public static final String GRANT_TYPE_CLIENT_CREDENTIALS = "client_credentials";
	public static final String GRANT_TYPE_DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code";

	public static final Set<String> SUPPORTED_AUTH_METHODS = Set.of(
			AUTH_METHOD_NONE,
			AUTH_METHOD_CLIENT_SECRET_BASIC,
			AUTH_METHOD_CLIENT_SECRET_POST,
			AUTH_METHOD_PRIVATE_KEY_JWT,
			AUTH_METHOD_TLS_CLIENT_AUTH,
			AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH
	);

	public static final Set<String> SUPPORTED_SIGNING_ALGORITHMS = Set.of(
			"RS256", "RS384", "RS512",
			"PS256", "PS384", "PS512",
			"ES256", "ES384", "ES512"
	);

	private static final Set<String> SUPPORTED_GRANT_TYPES = Set.of(
			GRANT_TYPE_AUTHORIZATION_CODE,
			GRANT_TYPE_REFRESH_TOKEN,
			GRANT_TYPE_CLIENT_CREDENTIALS,
			GRANT_TYPE_DEVICE_CODE
	);
	private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]", "::1");
	private static final Set<String> BLOCKED_REDIRECT_SCHEMES = Set.of(
			"javascript", "data", "vbscript", "file", "blob", "about",
			"ftp", "ftps", "mailto", "tel", "ws", "wss"
	);

	public static final int DEFAULT_PAGE_SIZE = 25;
	public static final int GENERATED_CLIENT_ID_LENGTH = 32;
	private static final char[] BASE62_ALPHABET =
			"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz".toCharArray();
	private static final int MAX_CLIENT_ID_GENERATION_ATTEMPTS = 8;
	private static final int MAX_PAGE_SIZE = 100;
	private static final int MAX_CLIENT_ID_LENGTH = 128;
	private static final int MAX_CLIENT_NAME_LENGTH = 255;
	private static final int SECRET_BYTE_LENGTH = 32;
	private static final int SECRET_PREFIX_LENGTH = 6;
	private static final Pattern CLIENT_ID_PATTERN = Pattern.compile("^[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?$");
	private static final Pattern SCOPE_PATTERN = Pattern.compile("^[a-zA-Z0-9._:/-]+$");
	private static final Pattern CUSTOM_SCHEME_PATTERN = Pattern.compile("^[a-z][a-z0-9+.-]*$");
	private static final long CACHE_MAX_SIZE = 2_000;
	private static final long KNOWN_CLIENT_IDS_CACHE_MAX_SIZE = 500;
	private static final int KNOWN_CLIENT_IDS_SET_LIMIT = 1_000;
	private static final Duration CACHE_TTL = Duration.ofMinutes(2);
	private static final String CACHE_NAME = "oauth2-client";

	private final OAuth2ClientRepository clientRepository;
	private final OAuth2ClientQueryRepository clientQueryRepository;
	private final OAuth2ClientCredentialRepository credentialRepository;
	private final PasswordEncoder passwordEncoder;
	private final ClientJwkSetUrlValidator jwkSetUrlValidator;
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
	private final Cache<UUID, Set<String>> allowedWebOriginsByRealmCache = Caffeine.newBuilder()
			.maximumSize(KNOWN_CLIENT_IDS_CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.build();

	@Autowired
	public OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			OAuth2ClientQueryRepository clientQueryRepository,
			OAuth2ClientCredentialRepository credentialRepository,
			PasswordEncoder passwordEncoder,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager,
			ObjectProvider<OutboundUrlValidator.DnsResolver> dnsResolverProvider
	) {
		this(
				clientRepository,
				clientQueryRepository,
				credentialRepository,
				passwordEncoder,
				createJwkSetUrlValidator(dnsResolverProvider),
				Clock.systemUTC(),
				new SecureRandom(),
				cacheInvalidationService,
				transactionManager
		);
	}

	private static ClientJwkSetUrlValidator createJwkSetUrlValidator(
			ObjectProvider<OutboundUrlValidator.DnsResolver> dnsResolverProvider
	) {
		OutboundUrlValidator.DnsResolver dnsResolver = dnsResolverProvider != null
				? dnsResolverProvider.getIfAvailable(() -> InetAddress::getAllByName)
				: InetAddress::getAllByName;
		return new ClientJwkSetUrlValidator(false, dnsResolver::resolve);
	}

	public OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			PasswordEncoder passwordEncoder,
			CacheInvalidationService cacheInvalidationService
	) {
		this(clientRepository, null, null, passwordEncoder, new ClientJwkSetUrlValidator(), Clock.systemUTC(), new SecureRandom(), cacheInvalidationService, null);
	}

	public OAuth2ClientService(OAuth2ClientRepository clientRepository, PasswordEncoder passwordEncoder) {
		this(clientRepository, null, null, passwordEncoder, new ClientJwkSetUrlValidator(), Clock.systemUTC(), new SecureRandom(), CacheInvalidationService.noop(), null);
	}

	OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			PasswordEncoder passwordEncoder,
			Clock clock,
			SecureRandom secureRandom
	) {
		this(clientRepository, null, null, passwordEncoder, new ClientJwkSetUrlValidator(), clock, secureRandom, CacheInvalidationService.noop(), null);
	}

	OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			PasswordEncoder passwordEncoder,
			Clock clock,
			SecureRandom secureRandom,
			CacheInvalidationService cacheInvalidationService
	) {
		this(clientRepository, null, null, passwordEncoder, new ClientJwkSetUrlValidator(), clock, secureRandom, cacheInvalidationService, null);
	}

	OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			PasswordEncoder passwordEncoder,
			Clock clock,
			SecureRandom secureRandom,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(clientRepository, null, null, passwordEncoder, new ClientJwkSetUrlValidator(), clock, secureRandom, cacheInvalidationService, transactionManager);
	}

	OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			OAuth2ClientQueryRepository clientQueryRepository,
			OAuth2ClientCredentialRepository credentialRepository,
			PasswordEncoder passwordEncoder,
			ClientJwkSetUrlValidator jwkSetUrlValidator,
			Clock clock,
			SecureRandom secureRandom,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this.clientRepository = clientRepository;
		this.clientQueryRepository = clientQueryRepository;
		this.credentialRepository = credentialRepository;
		this.passwordEncoder = passwordEncoder;
		this.jwkSetUrlValidator = jwkSetUrlValidator != null ? jwkSetUrlValidator : new ClientJwkSetUrlValidator();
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
		ValidatedSettings validated = validateSettings(settings, this.jwkSetUrlValidator);

		boolean hasExplicitSecret = rawClientSecret != null && !rawClientSecret.isBlank();
		if (!validated.usesClientSecret() && hasExplicitSecret) {
			throw new IllegalArgumentException("Clients without client_secret authentication must not specify a client secret");
		}

		String rawSecret;
		String secretHash;
		if (!validated.usesClientSecret()) {
			rawSecret = null;
			secretHash = null;
		}
		else if (hasExplicitSecret) {
			rawSecret = rawClientSecret;
			secretHash = passwordEncoder.encode(rawSecret);
		}
		else {
			rawSecret = generateClientSecret();
			secretHash = Sha256SecretPasswordEncoder.encodePrefixed(rawSecret);
		}

		Instant timestamp = now();
		if (clientId != null && !clientId.isBlank()) {
			String normalizedClientId = normalizeClientId(clientId);
			if (clientIdExists(realmId, normalizedClientId)) {
				throw new OAuth2ClientAlreadyExistsException("OAuth2 client already exists with clientId: " + normalizedClientId);
			}
			return saveCreatedClient(realmId, normalizedClientId, validated, rawSecret, secretHash, timestamp);
		}

		for (int attempt = 0; attempt < MAX_CLIENT_ID_GENERATION_ATTEMPTS; attempt++) {
			String candidate = generateClientId();
			if (clientIdExists(realmId, candidate)) {
				continue;
			}
			try {
				return saveCreatedClient(realmId, candidate, validated, rawSecret, secretHash, timestamp);
			}
			catch (OAuth2ClientAlreadyExistsException ignored) {
				// Retry on concurrent collision for auto-generated client ID
			}
		}
		throw new IllegalStateException(
				"Failed to generate a unique client ID after " + MAX_CLIENT_ID_GENERATION_ATTEMPTS + " attempts");
	}

	private boolean clientIdExists(UUID realmId, String clientId) {
		return CacheInvalidationService.isInWriteTransaction()
				? clientRepository.existsByRealmIdAndClientId(realmId, clientId)
				: executeRead(() -> clientRepository.existsByRealmIdAndClientId(realmId, clientId));
	}

	private OAuth2ClientWithSecret saveCreatedClient(
			UUID realmId,
			String clientId,
			ValidatedSettings validated,
			String rawSecret,
			String secretHash,
			Instant timestamp
	) {
		return executeWrite(() -> {
			try {
				OAuth2Client saved = clientRepository.save(OAuth2Client.create(
						realmId,
						clientId,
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
						validated.applicationType(),
						validated.firstParty(),
						validated.description(),
						validated.allowedWebOrigins(),
						validated.applicationLoginUri(),
						validated.nonVerifiableCallbackOverride(),
						validated.jwkSetUrl(),
						validated.tokenEndpointAuthSigningAlg(),
						validated.x509CertificateSubjectDn(),
						validated.iosTeamId(),
						validated.iosBundleId(),
						validated.androidPackageName(),
						validated.androidSha256Fingerprints(),
						validated.loginExperience(),
						validated.allowAnyOrgM2m(),
						validated.showOrgPrompt(),
						timestamp
				));
				if (secretHash != null && this.credentialRepository != null) {
					this.credentialRepository.save(OAuth2ClientCredential.clientSecret(
							realmId,
							saved.id(),
							"Primary secret",
							secretHash,
							secretPrefixOf(rawSecret),
							null,
							timestamp,
							"system"
					));
				}
				evict(saved);
				return new OAuth2ClientWithSecret(saved, rawSecret);
			}
			catch (DuplicateKeyException ex) {
				throw new OAuth2ClientAlreadyExistsException(
						"OAuth2 client already exists with clientId: " + clientId, ex);
			}
		});
	}

	public OAuth2Client update(UUID realmId, UUID id, OAuth2ClientSettings settings) {
		return update(realmId, id, settings, null);
	}

	public OAuth2Client update(UUID realmId, UUID id, OAuth2ClientSettings settings, String rawClientSecret) {
		requireRealmId(realmId);
		requireId(id);
		ValidatedSettings validated = validateSettings(settings, this.jwkSetUrlValidator);

		boolean hasExplicitSecret = rawClientSecret != null && !rawClientSecret.isBlank();
		if (!validated.usesClientSecret() && hasExplicitSecret) {
			throw new IllegalArgumentException("Public clients must not specify a client secret");
		}
		String explicitSecretHash = hasExplicitSecret ? passwordEncoder.encode(rawClientSecret) : null;

		return executeWrite(() -> {
			OAuth2Client existing = getById(realmId, id);
			Instant timestamp = now();
			String secretHash;
			if (!validated.usesClientSecret()) {
				secretHash = validated.isPublic() ? null : existing.clientSecretHash();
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
					validated.applicationType(),
					validated.firstParty(),
					validated.description(),
					validated.allowedWebOrigins(),
					validated.applicationLoginUri(),
					validated.nonVerifiableCallbackOverride(),
					validated.jwkSetUrl(),
					validated.tokenEndpointAuthSigningAlg(),
					validated.x509CertificateSubjectDn(),
					validated.iosTeamId(),
					validated.iosBundleId(),
					validated.androidPackageName(),
					validated.androidSha256Fingerprints(),
					validated.loginExperience(),
					validated.allowAnyOrgM2m(),
					validated.showOrgPrompt(),
					timestamp
			));
			if (explicitSecretHash != null && this.credentialRepository != null) {
				revokeActiveSecretsInternal(realmId, updated.id(), timestamp);
				this.credentialRepository.save(OAuth2ClientCredential.clientSecret(
						realmId,
						updated.id(),
						"Updated secret",
						explicitSecretHash,
						secretPrefixOf(rawClientSecret),
						null,
						timestamp,
						"system"
				));
			}
			else if (validated.isPublic() && this.credentialRepository != null) {
				revokeActiveSecretsInternal(realmId, updated.id(), timestamp);
			}
			evict(updated);
			return updated;
		});
	}

	public OAuth2ClientWithSecret updateAuthenticationMethod(
			UUID realmId,
			UUID id,
			List<String> authenticationMethods,
			String jwkSetUrl,
			String tokenEndpointAuthSigningAlg,
			String x509CertificateSubjectDn,
			String actorUsername
	) {
		requireRealmId(realmId);
		requireId(id);
		return executeWrite(() -> {
			OAuth2Client existing = getById(realmId, id);
			boolean switchingToPublic = authenticationMethods != null && authenticationMethods.contains(AUTH_METHOD_NONE);
			OAuth2ClientSettings settings = new OAuth2ClientSettings(
					existing.clientName(),
					authenticationMethods,
					existing.grantTypes(),
					existing.redirectUris(),
					existing.postLogoutRedirectUris(),
					existing.scopes(),
					switchingToPublic || existing.requirePkce(),
					existing.requireConsent(),
					existing.includeGroupsClaim(),
					existing.accessTokenTtlSeconds(),
					existing.refreshTokenTtlSeconds(),
					existing.applicationType(),
					existing.firstParty(),
					existing.description(),
					existing.allowedWebOrigins(),
					existing.applicationLoginUri(),
					existing.nonVerifiableCallbackOverride(),
					jwkSetUrl,
					tokenEndpointAuthSigningAlg,
					x509CertificateSubjectDn,
					existing.iosTeamId(),
					existing.iosBundleId(),
					existing.androidPackageName(),
					existing.androidSha256Fingerprints(),
					existing.loginExperience(),
					existing.allowAnyOrgM2m(),
					existing.showOrgPrompt()
			);
			ValidatedSettings validated = validateSettings(settings, this.jwkSetUrlValidator);
			Instant timestamp = now();
			String generatedRawSecret = null;
			String secretHash = existing.clientSecretHash();

			if (validated.usesClientSecret() && !hasActiveSecret(realmId, existing.id(), existing.clientSecretHash(), timestamp)) {
				generatedRawSecret = generateClientSecret();
				secretHash = Sha256SecretPasswordEncoder.encodePrefixed(generatedRawSecret);
				if (this.credentialRepository != null) {
					this.credentialRepository.save(OAuth2ClientCredential.clientSecret(
							realmId,
							existing.id(),
							"Primary secret",
							secretHash,
							secretPrefixOf(generatedRawSecret),
							null,
							timestamp,
							actorUsername
					));
				}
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
					validated.applicationType(),
					validated.firstParty(),
					validated.description(),
					validated.allowedWebOrigins(),
					validated.applicationLoginUri(),
					validated.nonVerifiableCallbackOverride(),
					validated.jwkSetUrl(),
					validated.tokenEndpointAuthSigningAlg(),
					validated.x509CertificateSubjectDn(),
					validated.iosTeamId(),
					validated.iosBundleId(),
					validated.androidPackageName(),
					validated.androidSha256Fingerprints(),
					validated.loginExperience(),
					validated.allowAnyOrgM2m(),
					validated.showOrgPrompt(),
					timestamp
			));
			evict(updated);
			return new OAuth2ClientWithSecret(updated, generatedRawSecret);
		});
	}

	public OAuth2ClientWithSecret rotateSecret(UUID realmId, UUID id) {
		requireRealmId(realmId);
		requireId(id);
		OAuth2Client preCheck = getById(realmId, id);
		if (preCheck.isPublic()) {
			throw new IllegalArgumentException("Cannot rotate client secret for a public client");
		}
		if (!preCheck.usesClientSecret()) {
			throw new IllegalArgumentException("Cannot rotate client secret for a client that does not use client_secret authentication");
		}

		String rawSecret = generateClientSecret();
		String secretHash = Sha256SecretPasswordEncoder.encodePrefixed(rawSecret);

		return executeWrite(() -> {
			OAuth2Client existing = getById(realmId, id);
			if (existing.isPublic()) {
				throw new IllegalArgumentException("Cannot rotate client secret for a public client");
			}
			if (!existing.usesClientSecret()) {
				throw new IllegalArgumentException("Cannot rotate client secret for a client that does not use client_secret authentication");
			}
			Instant timestamp = now();
			if (this.credentialRepository != null) {
				revokeActiveSecretsInternal(realmId, existing.id(), timestamp);
				this.credentialRepository.save(OAuth2ClientCredential.clientSecret(
						realmId,
						existing.id(),
						"Rotated secret",
						secretHash,
						secretPrefixOf(rawSecret),
						null,
						timestamp,
						"system"
				));
			}
			OAuth2Client updated = clientRepository.save(existing.withClientSecretHash(secretHash, timestamp));
			evict(updated);
			return new OAuth2ClientWithSecret(updated, rawSecret);
		});
	}

	void syncClientSecretHashAndEvict(UUID realmId, UUID id, String secretHash) {
		executeWrite(() -> {
			OAuth2Client existing = getById(realmId, id);
			OAuth2Client updated = clientRepository.save(existing.withClientSecretHash(secretHash, now()));
			evict(updated);
			return updated;
		});
	}

	void evictClientCache(OAuth2Client client) {
		if (client != null) {
			evict(client);
		}
	}

	public boolean verifySecret(UUID realmId, UUID id, String rawSecret) {
		requireRealmId(realmId);
		if (id == null || rawSecret == null || rawSecret.isEmpty()) {
			return false;
		}
		Optional<OAuth2Client> loadedClient = CacheInvalidationService.isInWriteTransaction()
				? clientRepository.findByRealmIdAndId(realmId, id)
				: executeRead(() -> clientRepository.findByRealmIdAndId(realmId, id));
		if (loadedClient.isEmpty() || !loadedClient.get().usesClientSecret()) {
			return false;
		}
		OAuth2Client client = loadedClient.get();
		if (this.credentialRepository != null) {
			List<OAuth2ClientCredential> secretRows = CacheInvalidationService.isInWriteTransaction()
					? this.credentialRepository.findAllByRealmIdAndRegisteredClientIdAndCredentialTypeOrderByCreatedAtDesc(
							realmId, id, OAuth2ClientCredentialType.CLIENT_SECRET)
					: executeRead(() -> this.credentialRepository
							.findAllByRealmIdAndRegisteredClientIdAndCredentialTypeOrderByCreatedAtDesc(
									realmId, id, OAuth2ClientCredentialType.CLIENT_SECRET));
			if (!secretRows.isEmpty()) {
				Instant current = now();
				for (OAuth2ClientCredential row : secretRows) {
					if (row.isActive(current) && row.secretHash() != null
							&& this.passwordEncoder.matches(rawSecret, row.secretHash())) {
						return true;
					}
				}
				// Allow legacy direct-DB hash updates only if the hash is not tracked as revoked/expired.
				String legacyHash = client.clientSecretHash();
				if (legacyHash == null || secretRows.stream().anyMatch(row -> legacyHash.equals(row.secretHash()))) {
					return false;
				}
				return this.passwordEncoder.matches(rawSecret, legacyHash);
			}
		}
		return client.clientSecretHash() != null
				&& passwordEncoder.matches(rawSecret, client.clientSecretHash());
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

	public OAuth2Client updateAnyOrgM2m(UUID realmId, UUID id, boolean allowAnyOrgM2m) {
		requireRealmId(realmId);
		requireId(id);
		return executeWrite(() -> {
			OAuth2Client existing = getById(realmId, id);
			if (allowAnyOrgM2m && !existing.supportsClientCredentials()) {
				throw new IllegalArgumentException(
						"Client must support client_credentials grant to enable Any Organization M2M access");
			}
			if (existing.allowAnyOrgM2m() == allowAnyOrgM2m) {
				return existing;
			}
			OAuth2Client updated = clientRepository.save(existing.withAllowAnyOrgM2m(allowAnyOrgM2m, now()));
			evict(updated);
			return updated;
		});
	}

	public List<OAuth2Client> findM2mClientsByRealm(UUID realmId) {
		requireRealmId(realmId);
		return findAllByRealm(realmId).stream()
				.filter(OAuth2Client::supportsClientCredentials)
				.toList();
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

	public Set<String> findAllowedWebOriginsByRealm(UUID realmId) {
		requireRealmId(realmId);
		if (this.clientQueryRepository == null) {
			return Set.of();
		}
		if (CacheInvalidationService.isInWriteTransaction()) {
			return Set.copyOf(this.clientQueryRepository.findAllowedWebOriginsByRealm(realmId));
		}
		Set<String> cached = this.allowedWebOriginsByRealmCache.getIfPresent(realmId);
		if (cached != null) {
			return cached;
		}
		long version = this.cacheVersion.get();
		Set<String> loaded = Set.copyOf(
				executeRead(() -> this.clientQueryRepository.findAllowedWebOriginsByRealm(realmId)));
		if (this.cacheVersion.get() == version) {
			this.allowedWebOriginsByRealmCache.put(realmId, loaded);
		}
		return loaded;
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
		this.allowedWebOriginsByRealmCache.invalidateAll();
	}

	private boolean hasActiveSecret(UUID realmId, UUID clientId, String fallbackHash, Instant current) {
		if (this.credentialRepository != null) {
			List<OAuth2ClientCredential> rows = this.credentialRepository
					.findAllByRealmIdAndRegisteredClientIdAndCredentialTypeOrderByCreatedAtDesc(
							realmId, clientId, OAuth2ClientCredentialType.CLIENT_SECRET);
			if (!rows.isEmpty()) {
				return rows.stream().anyMatch(row -> row.isActive(current) && row.secretHash() != null);
			}
		}
		return fallbackHash != null && !fallbackHash.isBlank();
	}

	private void revokeActiveSecretsInternal(UUID realmId, UUID clientId, Instant timestamp) {
		List<OAuth2ClientCredential> rows = this.credentialRepository
				.findAllByRealmIdAndRegisteredClientIdAndCredentialTypeOrderByCreatedAtDesc(
						realmId, clientId, OAuth2ClientCredentialType.CLIENT_SECRET);
		for (OAuth2ClientCredential row : rows) {
			if (!row.isRevoked()) {
				this.credentialRepository.save(row.withRevokedAt(timestamp));
			}
		}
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
			this.allowedWebOriginsByRealmCache.invalidate(realmId);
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
			this.allowedWebOriginsByRealmCache.invalidate(realmId);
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

	public String generateClientId() {
		StringBuilder sb = new StringBuilder(GENERATED_CLIENT_ID_LENGTH);
		for (int i = 0; i < GENERATED_CLIENT_ID_LENGTH; i++) {
			sb.append(BASE62_ALPHABET[this.secureRandom.nextInt(BASE62_ALPHABET.length)]);
		}
		return sb.toString();
	}

	String generateClientSecret() {
		byte[] bytes = new byte[SECRET_BYTE_LENGTH];
		secureRandom.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	static String secretPrefixOf(String rawSecret) {
		if (rawSecret == null || rawSecret.isEmpty()) {
			return null;
		}
		return rawSecret.length() <= SECRET_PREFIX_LENGTH
				? rawSecret
				: rawSecret.substring(0, SECRET_PREFIX_LENGTH);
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

	private static ValidatedSettings validateSettings(
			OAuth2ClientSettings settings,
			ClientJwkSetUrlValidator jwkSetUrlValidator
	) {
		if (settings == null) {
			throw new IllegalArgumentException("Client settings must not be null");
		}
		String clientName = normalizeClientName(settings.clientName());
		String description = normalizeDescription(settings.description());
		OAuth2ApplicationType applicationType = settings.applicationType() != null
				? settings.applicationType()
				: OAuth2ApplicationType.GENERIC;
		boolean firstParty = settings.firstParty();
		boolean requireConsent = !firstParty || settings.requireConsent();

		List<String> authMethods = normalizeAuthenticationMethods(settings.authenticationMethods());
		boolean isPublic = authMethods.contains(AUTH_METHOD_NONE);
		boolean usesClientSecret = authMethods.contains(AUTH_METHOD_CLIENT_SECRET_BASIC)
				|| authMethods.contains(AUTH_METHOD_CLIENT_SECRET_POST);
		boolean usesPrivateKeyJwt = authMethods.contains(AUTH_METHOD_PRIVATE_KEY_JWT);
		boolean usesTlsClientAuth = authMethods.contains(AUTH_METHOD_TLS_CLIENT_AUTH);

		List<String> grantTypes = normalizeGrantTypes(settings.grantTypes(), isPublic);
		List<String> redirectUris = normalizeRedirectUris(settings.redirectUris(), "Redirect URI");
		List<String> postLogoutRedirectUris = normalizeRedirectUris(
				settings.postLogoutRedirectUris(), "Post-logout redirect URI");
		List<String> allowedWebOrigins = normalizeAllowedWebOrigins(settings.allowedWebOrigins());
		String applicationLoginUri = normalizeApplicationLoginUri(settings.applicationLoginUri());
		List<String> scopes = normalizeScopes(settings.scopes());

		String jwkSetUrl = normalizeOptionalJwkSetUrl(settings.jwkSetUrl(), jwkSetUrlValidator);
		String signingAlg = normalizeSigningAlgorithm(settings.tokenEndpointAuthSigningAlg(), usesPrivateKeyJwt);
		String x509SubjectDn = normalizeSubjectDn(settings.x509CertificateSubjectDn(), usesTlsClientAuth);
		ClientApplicationIdsValidator.NormalizedApplicationIds appIds = ClientApplicationIdsValidator.validate(
				settings.iosTeamId(),
				settings.iosBundleId(),
				settings.androidPackageName(),
				settings.androidSha256Fingerprints()
		);

		if (isPublic && !settings.requirePkce()) {
			throw new IllegalArgumentException("Public clients must require PKCE");
		}
		if (settings.accessTokenTtlSeconds() <= 0) {
			throw new IllegalArgumentException("Access token TTL must be positive");
		}
		if (settings.refreshTokenTtlSeconds() <= 0) {
			throw new IllegalArgumentException("Refresh token TTL must be positive");
		}

		ClientLoginExperience loginExperience = settings.loginExperience() != null
				? settings.loginExperience()
				: ClientLoginExperience.INDIVIDUALS;
		boolean allowAnyOrgM2m = settings.allowAnyOrgM2m() && grantTypes.contains(GRANT_TYPE_CLIENT_CREDENTIALS);
		if (settings.allowAnyOrgM2m() && !grantTypes.contains(GRANT_TYPE_CLIENT_CREDENTIALS)) {
			throw new IllegalArgumentException(
					"Client must support client_credentials grant to enable Any Organization M2M access");
		}
		boolean showOrgPrompt = loginExperience != ClientLoginExperience.INDIVIDUALS && settings.showOrgPrompt();

		return new ValidatedSettings(
				clientName,
				authMethods,
				grantTypes,
				redirectUris,
				postLogoutRedirectUris,
				scopes,
				settings.requirePkce(),
				requireConsent,
				settings.includeGroupsClaim(),
				settings.accessTokenTtlSeconds(),
				settings.refreshTokenTtlSeconds(),
				applicationType,
				firstParty,
				description,
				allowedWebOrigins,
				applicationLoginUri,
				settings.nonVerifiableCallbackOverride(),
				jwkSetUrl,
				signingAlg,
				x509SubjectDn,
				appIds.iosTeamId(),
				appIds.iosBundleId(),
				appIds.androidPackageName(),
				appIds.androidSha256Fingerprints(),
				loginExperience,
				allowAnyOrgM2m,
				showOrgPrompt,
				isPublic,
				usesClientSecret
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

	private static String normalizeDescription(String description) {
		if (description == null || description.isBlank()) {
			return null;
		}
		String trimmed = description.trim();
		if (trimmed.length() > OAuth2Client.MAX_DESCRIPTION_LENGTH) {
			throw new IllegalArgumentException(
					"Description must not exceed " + OAuth2Client.MAX_DESCRIPTION_LENGTH + " characters");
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
		if (BLOCKED_REDIRECT_SCHEMES.contains(scheme)) {
			throw new IllegalArgumentException(fieldName + " uses a disallowed scheme: " + trimmed);
		}
		if ("https".equals(scheme)) {
			String host = uri.getHost();
			if (host == null || host.isBlank()) {
				throw new IllegalArgumentException(fieldName + " must include a valid host: " + trimmed);
			}
			return trimmed;
		}
		if ("http".equals(scheme)) {
			String host = uri.getHost();
			if (host != null && !host.isBlank() && LOOPBACK_HOSTS.contains(host.toLowerCase(Locale.ROOT))) {
				return trimmed;
			}
			throw new IllegalArgumentException(
					fieldName + " must use https or http loopback (localhost, 127.0.0.1, [::1]): " + trimmed);
		}
		if (CUSTOM_SCHEME_PATTERN.matcher(scheme).matches()) {
			String ssp = uri.getRawSchemeSpecificPart();
			if (ssp == null || ssp.isBlank()) {
				throw new IllegalArgumentException(fieldName + " is not a valid custom-scheme URI: " + trimmed);
			}
			return trimmed;
		}
		throw new IllegalArgumentException(
				fieldName + " must use https, http loopback, or a valid custom scheme: " + trimmed);
	}

	private static List<String> normalizeAllowedWebOrigins(List<String> origins) {
		if (origins == null || origins.isEmpty()) {
			return List.of();
		}
		LinkedHashSet<String> normalized = new LinkedHashSet<>();
		for (String rawOrigin : origins) {
			normalized.add(validateOrigin(rawOrigin));
		}
		return List.copyOf(normalized);
	}

	private static String validateOrigin(String rawOrigin) {
		if (rawOrigin == null || rawOrigin.isBlank()) {
			throw new IllegalArgumentException("Allowed web origin must not be blank");
		}
		String trimmed = rawOrigin.trim();
		if (trimmed.contains("*")) {
			throw new IllegalArgumentException("Allowed web origin must not contain wildcards: " + trimmed);
		}
		URI uri;
		try {
			uri = URI.create(trimmed);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException("Allowed web origin is not a valid URI: " + trimmed, ex);
		}
		if (!uri.isAbsolute() || uri.getRawUserInfo() != null || uri.getRawFragment() != null || uri.getRawQuery() != null) {
			throw new IllegalArgumentException("Allowed web origin must be an exact origin without query, fragment, or userinfo: " + trimmed);
		}
		String path = uri.getRawPath();
		if (path != null && !path.isEmpty() && !"/".equals(path)) {
			throw new IllegalArgumentException("Allowed web origin must not include a path: " + trimmed);
		}
		String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
		String host = uri.getHost();
		if (host == null || host.isBlank()) {
			throw new IllegalArgumentException("Allowed web origin must include a valid host: " + trimmed);
		}
		if ("http".equals(scheme) && !LOOPBACK_HOSTS.contains(host.toLowerCase(Locale.ROOT))) {
			throw new IllegalArgumentException("Allowed web origin must use https or http loopback: " + trimmed);
		}
		if (!"https".equals(scheme) && !"http".equals(scheme)) {
			throw new IllegalArgumentException("Allowed web origin must use https or http loopback: " + trimmed);
		}
		int port = uri.getPort();
		if (port != -1 && (port < 1 || port > 65535)) {
			throw new IllegalArgumentException("Allowed web origin contains an invalid port: " + trimmed);
		}
		String lowerHost = host.toLowerCase(Locale.ROOT);
		return port == -1
				? scheme + "://" + lowerHost
				: scheme + "://" + lowerHost + ":" + port;
	}

	private static String normalizeApplicationLoginUri(String rawUri) {
		if (rawUri == null || rawUri.isBlank()) {
			return null;
		}
		String trimmed = rawUri.trim();
		if (trimmed.contains("*")) {
			throw new IllegalArgumentException("Application login URI must not contain wildcards");
		}
		URI uri;
		try {
			uri = URI.create(trimmed);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException("Application login URI is not a valid URI", ex);
		}
		if (!uri.isAbsolute() || uri.getRawUserInfo() != null || uri.getRawFragment() != null) {
			throw new IllegalArgumentException("Application login URI must be an absolute URI without userinfo or fragment");
		}
		String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
		String host = uri.getHost();
		if (host == null || host.isBlank()) {
			throw new IllegalArgumentException("Application login URI must include a valid host");
		}
		if ("https".equals(scheme)) {
			return trimmed;
		}
		if ("http".equals(scheme) && LOOPBACK_HOSTS.contains(host.toLowerCase(Locale.ROOT))) {
			return trimmed;
		}
		throw new IllegalArgumentException("Application login URI must use https or http loopback");
	}

	private static String normalizeOptionalJwkSetUrl(String rawUrl, ClientJwkSetUrlValidator validator) {
		if (rawUrl == null || rawUrl.isBlank()) {
			return null;
		}
		return validator.validateForSave(rawUrl);
	}

	private static String normalizeSigningAlgorithm(String rawAlg, boolean usesPrivateKeyJwt) {
		if (rawAlg == null || rawAlg.isBlank()) {
			return usesPrivateKeyJwt ? "RS256" : null;
		}
		String normalized = rawAlg.trim().toUpperCase(Locale.ROOT);
		if (!SUPPORTED_SIGNING_ALGORITHMS.contains(normalized)) {
			throw new IllegalArgumentException(
					"Unsupported token endpoint signing algorithm: " + rawAlg + " (only asymmetric RS/PS/ES algorithms are allowed)");
		}
		return normalized;
	}

	private static String normalizeSubjectDn(String rawSubjectDn, boolean usesTlsClientAuth) {
		if (rawSubjectDn == null || rawSubjectDn.isBlank()) {
			if (usesTlsClientAuth) {
				throw new IllegalArgumentException("X.509 certificate Subject DN is required for tls_client_auth");
			}
			return null;
		}
		try {
			return new X500Principal(rawSubjectDn.trim()).getName();
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException("Invalid X.509 certificate Subject DN syntax", ex);
		}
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
			OAuth2ApplicationType applicationType,
			boolean firstParty,
			String description,
			List<String> allowedWebOrigins,
			String applicationLoginUri,
			Boolean nonVerifiableCallbackOverride,
			String jwkSetUrl,
			String tokenEndpointAuthSigningAlg,
			String x509CertificateSubjectDn,
			String iosTeamId,
			String iosBundleId,
			String androidPackageName,
			String androidSha256Fingerprints,
			ClientLoginExperience loginExperience,
			boolean allowAnyOrgM2m,
			boolean showOrgPrompt,
			boolean isPublic,
			boolean usesClientSecret
	) {
	}

}
