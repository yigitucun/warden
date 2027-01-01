package com.yigitucun.warden.client.application;

import java.net.InetAddress;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Supplier;

import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.client.application.OAuth2ClientSettingsValidator.ValidatedSettings;
import com.yigitucun.warden.client.domain.ClaimTemplateCodec;
import com.yigitucun.warden.client.domain.ClaimTemplateRule;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.domain.OAuth2ClientCredential;
import com.yigitucun.warden.client.domain.OAuth2ClientCredentialType;
import com.yigitucun.warden.client.infrastructure.OAuth2ClientCredentialRepository;
import com.yigitucun.warden.client.infrastructure.OAuth2ClientQueryRepository;
import com.yigitucun.warden.client.infrastructure.OAuth2ClientRepository;
import com.yigitucun.warden.credential.application.Sha256SecretPasswordEncoder;
import com.yigitucun.warden.outbound.OutboundUrlValidator;
import io.micrometer.core.instrument.MeterRegistry;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;
import com.yigitucun.warden.client.infrastructure.ClientRuntimeHints;
import org.springframework.context.annotation.ImportRuntimeHints;

@ImportRuntimeHints(ClientRuntimeHints.class)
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

	public static final int DEFAULT_PAGE_SIZE = 25;
	public static final int GENERATED_CLIENT_ID_LENGTH = 32;
	private static final char[] BASE62_ALPHABET =
			"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz".toCharArray();
	private static final int MAX_CLIENT_ID_GENERATION_ATTEMPTS = 8;
	private static final int MAX_PAGE_SIZE = 100;
	private static final int SECRET_BYTE_LENGTH = 32;
	private static final int SECRET_PREFIX_LENGTH = 6;
	private static final int KNOWN_CLIENT_IDS_SET_LIMIT = 1_000;

	private final OAuth2ClientRepository clientRepository;
	private final OAuth2ClientQueryRepository clientQueryRepository;
	private final OAuth2ClientCredentialRepository credentialRepository;
	private final PasswordEncoder passwordEncoder;
	private final ClientJwkSetUrlValidator jwkSetUrlValidator;
	private final ClientBackChannelLogoutUriValidator backChannelLogoutUriValidator;
	private final Clock clock;
	private final SecureRandom secureRandom;
	private final OAuth2ClientCache clientCache;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;

	@Autowired
	public OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			OAuth2ClientQueryRepository clientQueryRepository,
			OAuth2ClientCredentialRepository credentialRepository,
			PasswordEncoder passwordEncoder,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager,
			ObjectProvider<OutboundUrlValidator.DnsResolver> dnsResolverProvider,
			ObjectProvider<MeterRegistry> meterRegistryProvider,
			@Value("${warden.oidc.backchannel-logout.allow-insecure-targets:false}") boolean allowInsecureBackChannelLogoutTargets
	) {
		this(
				clientRepository,
				clientQueryRepository,
				credentialRepository,
				passwordEncoder,
				createJwkSetUrlValidator(dnsResolverProvider),
				createBackChannelLogoutUriValidator(allowInsecureBackChannelLogoutTargets, dnsResolverProvider),
				Clock.systemUTC(),
				new SecureRandom(),
				cacheInvalidationService,
				transactionManager,
				meterRegistryProvider != null ? meterRegistryProvider.getIfAvailable() : null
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

	private static ClientBackChannelLogoutUriValidator createBackChannelLogoutUriValidator(
			boolean allowInsecureTargets,
			ObjectProvider<OutboundUrlValidator.DnsResolver> dnsResolverProvider
	) {
		OutboundUrlValidator.DnsResolver dnsResolver = dnsResolverProvider != null
				? dnsResolverProvider.getIfAvailable(() -> InetAddress::getAllByName)
				: InetAddress::getAllByName;
		return new ClientBackChannelLogoutUriValidator(allowInsecureTargets, dnsResolver::resolve);
	}

	public OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			PasswordEncoder passwordEncoder,
			CacheInvalidationService cacheInvalidationService
	) {
		this(clientRepository, null, null, passwordEncoder, new ClientJwkSetUrlValidator(),
				new ClientBackChannelLogoutUriValidator(), Clock.systemUTC(), new SecureRandom(),
				cacheInvalidationService, null, null);
	}

	public OAuth2ClientService(OAuth2ClientRepository clientRepository, PasswordEncoder passwordEncoder) {
		this(clientRepository, null, null, passwordEncoder, new ClientJwkSetUrlValidator(),
				new ClientBackChannelLogoutUriValidator(), Clock.systemUTC(), new SecureRandom(),
				CacheInvalidationService.noop(), null, null);
	}

	OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			PasswordEncoder passwordEncoder,
			Clock clock,
			SecureRandom secureRandom
	) {
		this(clientRepository, null, null, passwordEncoder, new ClientJwkSetUrlValidator(),
				new ClientBackChannelLogoutUriValidator(), clock, secureRandom, CacheInvalidationService.noop(), null, null);
	}

	OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			PasswordEncoder passwordEncoder,
			Clock clock,
			SecureRandom secureRandom,
			CacheInvalidationService cacheInvalidationService
	) {
		this(clientRepository, null, null, passwordEncoder, new ClientJwkSetUrlValidator(),
				new ClientBackChannelLogoutUriValidator(), clock, secureRandom, cacheInvalidationService, null, null);
	}

	OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			PasswordEncoder passwordEncoder,
			Clock clock,
			SecureRandom secureRandom,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(clientRepository, null, null, passwordEncoder, new ClientJwkSetUrlValidator(),
				new ClientBackChannelLogoutUriValidator(), clock, secureRandom, cacheInvalidationService,
				transactionManager, null);
	}

	OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			OAuth2ClientQueryRepository clientQueryRepository,
			OAuth2ClientCredentialRepository credentialRepository,
			PasswordEncoder passwordEncoder,
			ClientJwkSetUrlValidator jwkSetUrlValidator,
			ClientBackChannelLogoutUriValidator backChannelLogoutUriValidator,
			Clock clock,
			SecureRandom secureRandom,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(
				clientRepository,
				clientQueryRepository,
				credentialRepository,
				passwordEncoder,
				jwkSetUrlValidator,
				backChannelLogoutUriValidator,
				clock,
				secureRandom,
				cacheInvalidationService,
				transactionManager,
				null
		);
	}

	OAuth2ClientService(
			OAuth2ClientRepository clientRepository,
			OAuth2ClientQueryRepository clientQueryRepository,
			OAuth2ClientCredentialRepository credentialRepository,
			PasswordEncoder passwordEncoder,
			ClientJwkSetUrlValidator jwkSetUrlValidator,
			ClientBackChannelLogoutUriValidator backChannelLogoutUriValidator,
			Clock clock,
			SecureRandom secureRandom,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager,
			@Nullable MeterRegistry meterRegistry
	) {
		this.clientRepository = clientRepository;
		this.clientQueryRepository = clientQueryRepository;
		this.credentialRepository = credentialRepository;
		this.passwordEncoder = passwordEncoder;
		this.jwkSetUrlValidator = jwkSetUrlValidator != null ? jwkSetUrlValidator : new ClientJwkSetUrlValidator();
		this.backChannelLogoutUriValidator = backChannelLogoutUriValidator != null
				? backChannelLogoutUriValidator
				: new ClientBackChannelLogoutUriValidator();
		this.clock = clock;
		this.secureRandom = secureRandom;
		this.clientCache = new OAuth2ClientCache(cacheInvalidationService, meterRegistry);
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
	}

	public static final class PreparedClientInput {

		private final ValidatedSettings validated;
		private final @Nullable String explicitRawSecret;
		private final @Nullable String explicitSecretHash;

		PreparedClientInput(
				ValidatedSettings validated,
				@Nullable String explicitRawSecret,
				@Nullable String explicitSecretHash
		) {
			this.validated = validated;
			this.explicitRawSecret = explicitRawSecret;
			this.explicitSecretHash = explicitSecretHash;
		}

		ValidatedSettings validated() {
			return this.validated;
		}

		@Nullable String explicitRawSecret() {
			return this.explicitRawSecret;
		}

		@Nullable String explicitSecretHash() {
			return this.explicitSecretHash;
		}

	}

	/**
	 * Validates client settings (including outbound DNS resolution for {@code jwkSetUrl} and
	 * {@code backchannelLogoutUri}) and hashes any caller-supplied {@code rawClientSecret} via
	 * Argon2id strictly outside a database transaction.
	 */
	public PreparedClientInput prepareClientInput(OAuth2ClientSettings settings, @Nullable String rawClientSecret) {
		ValidatedSettings validated = OAuth2ClientSettingsValidator.validate(
				settings, this.jwkSetUrlValidator, this.backChannelLogoutUriValidator);

		boolean hasExplicitSecret = rawClientSecret != null && !rawClientSecret.isBlank();
		if (!validated.usesClientSecret() && hasExplicitSecret) {
			throw new IllegalArgumentException(
					validated.isPublic()
							? "Public clients must not specify a client secret"
							: "Clients without client_secret authentication must not specify a client secret");
		}
		String explicitSecretHash = hasExplicitSecret ? passwordEncoder.encode(rawClientSecret) : null;
		return new PreparedClientInput(validated, hasExplicitSecret ? rawClientSecret : null, explicitSecretHash);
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
		return createWithSecret(realmId, clientId, settings, rawClientSecret, true, null);
	}

	public OAuth2ClientWithSecret createWithSecret(
			UUID realmId,
			String clientId,
			OAuth2ClientSettings settings,
			@Nullable String rawClientSecret,
			boolean enabled,
			@Nullable Consumer<OAuth2Client> postWriteAction
	) {
		requireRealmId(realmId);
		PreparedClientInput prepared = prepareClientInput(settings, rawClientSecret);
		return createPrepared(realmId, clientId, prepared, enabled, postWriteAction);
	}

	public OAuth2ClientWithSecret createPrepared(
			UUID realmId,
			@Nullable String clientId,
			PreparedClientInput prepared,
			boolean enabled,
			@Nullable Consumer<OAuth2Client> postWriteAction
	) {
		requireRealmId(realmId);
		ValidatedSettings validated = prepared.validated();

		String rawSecret;
		String secretHash;
		if (!validated.usesClientSecret()) {
			rawSecret = null;
			secretHash = null;
		}
		else if (prepared.explicitSecretHash() != null) {
			rawSecret = prepared.explicitRawSecret();
			secretHash = prepared.explicitSecretHash();
		}
		else {
			rawSecret = generateClientSecret();
			secretHash = Sha256SecretPasswordEncoder.encodePrefixed(rawSecret);
		}

		Instant timestamp = now();
		if (clientId != null && !clientId.isBlank()) {
			String normalizedClientId = OAuth2ClientSettingsValidator.normalizeClientId(clientId);
			if (clientIdExists(realmId, normalizedClientId)) {
				throw new OAuth2ClientAlreadyExistsException("OAuth2 client already exists with clientId: " + normalizedClientId);
			}
			return saveCreatedClient(realmId, normalizedClientId, validated, rawSecret, secretHash, enabled, timestamp, postWriteAction);
		}

		for (int attempt = 0; attempt < MAX_CLIENT_ID_GENERATION_ATTEMPTS; attempt++) {
			String candidate = generateClientId();
			if (clientIdExists(realmId, candidate)) {
				continue;
			}
			try {
				return saveCreatedClient(realmId, candidate, validated, rawSecret, secretHash, enabled, timestamp, postWriteAction);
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
			boolean enabled,
			Instant timestamp,
			@Nullable Consumer<OAuth2Client> postWriteAction
	) {
		return executeWrite(() -> {
			try {
				OAuth2Client toSave = OAuth2Client.create(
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
						validated.backchannelLogoutUri(),
						validated.backchannelLogoutSessionRequired(),
						timestamp
				);
				if (!enabled) {
					toSave = toSave.withEnabled(false, timestamp);
				}
				OAuth2Client saved = clientRepository.save(toSave);
				if (this.clientQueryRepository != null && !validated.claimTemplates().isEmpty()) {
					this.clientQueryRepository.updateClaimTemplates(
							realmId, saved.id(), validated.claimTemplatesJson(), timestamp);
				}
				saved = saved.withClaimTemplates(validated.claimTemplatesJson(), timestamp);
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
				if (postWriteAction != null) {
					postWriteAction.accept(saved);
				}
				this.clientCache.evict(saved);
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
		return update(realmId, id, settings, rawClientSecret, null, null);
	}

	public OAuth2Client update(
			UUID realmId,
			UUID id,
			OAuth2ClientSettings settings,
			@Nullable String rawClientSecret,
			@Nullable Boolean enabledOverride,
			@Nullable BiConsumer<OAuth2Client, OAuth2Client> postWriteAction
	) {
		requireRealmId(realmId);
		requireId(id);
		PreparedClientInput prepared = prepareClientInput(settings, rawClientSecret);
		return updatePrepared(realmId, id, prepared, enabledOverride, postWriteAction);
	}

	public OAuth2Client updatePrepared(
			UUID realmId,
			UUID id,
			PreparedClientInput prepared,
			@Nullable Boolean enabledOverride,
			@Nullable BiConsumer<OAuth2Client, OAuth2Client> postWriteAction
	) {
		requireRealmId(realmId);
		requireId(id);
		ValidatedSettings validated = prepared.validated();
		String explicitSecretHash = prepared.explicitSecretHash();
		String rawClientSecret = prepared.explicitRawSecret();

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

			OAuth2Client toSave = applyValidatedSettings(existing, secretHash, validated, timestamp);
			if (enabledOverride != null && enabledOverride != toSave.enabled()) {
				toSave = toSave.withEnabled(enabledOverride, timestamp);
			}
			OAuth2Client updated = clientRepository.save(toSave);
			if (this.clientQueryRepository != null
					&& !existing.claimTemplatesJson().equals(validated.claimTemplatesJson())) {
				this.clientQueryRepository.updateClaimTemplates(
						realmId, updated.id(), validated.claimTemplatesJson(), timestamp);
			}
			updated = updated.withClaimTemplates(validated.claimTemplatesJson(), timestamp);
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
			if (postWriteAction != null) {
				postWriteAction.accept(existing, updated);
			}
			this.clientCache.evict(updated);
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

		// Short read + TX-free URL/DNS validation before opening the DB write transaction.
		OAuth2Client snapshot = getById(realmId, id);
		boolean switchingToPublic = authenticationMethods != null && authenticationMethods.contains(AUTH_METHOD_NONE);
		OAuth2ClientSettings settings = new OAuth2ClientSettings(
				snapshot.clientName(),
				authenticationMethods,
				snapshot.grantTypes(),
				snapshot.redirectUris(),
				snapshot.postLogoutRedirectUris(),
				snapshot.scopes(),
				switchingToPublic || snapshot.requirePkce(),
				snapshot.requireConsent(),
				snapshot.includeGroupsClaim(),
				snapshot.accessTokenTtlSeconds(),
				snapshot.refreshTokenTtlSeconds(),
				snapshot.applicationType(),
				snapshot.firstParty(),
				snapshot.description(),
				snapshot.allowedWebOrigins(),
				snapshot.applicationLoginUri(),
				snapshot.nonVerifiableCallbackOverride(),
				jwkSetUrl,
				tokenEndpointAuthSigningAlg,
				x509CertificateSubjectDn,
				snapshot.iosTeamId(),
				snapshot.iosBundleId(),
				snapshot.androidPackageName(),
				snapshot.androidSha256Fingerprints(),
				snapshot.loginExperience(),
				snapshot.allowAnyOrgM2m(),
				snapshot.showOrgPrompt(),
				snapshot.backchannelLogoutUri(),
				snapshot.backchannelLogoutSessionRequired(),
				snapshot.claimTemplates()
		);
		ValidatedSettings validated = OAuth2ClientSettingsValidator.validate(
				settings, this.jwkSetUrlValidator, this.backChannelLogoutUriValidator);

		return executeWrite(() -> {
			OAuth2Client existing = getById(realmId, id);
			if (validated.isPublic() && existing.supportsClientCredentials()) {
				throw new IllegalArgumentException("Public clients cannot use client_credentials grant type");
			}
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
					existing.clientName(),
					secretHash,
					validated.authenticationMethods(),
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
					validated.jwkSetUrl(),
					validated.tokenEndpointAuthSigningAlg(),
					validated.x509CertificateSubjectDn(),
					existing.iosTeamId(),
					existing.iosBundleId(),
					existing.androidPackageName(),
					existing.androidSha256Fingerprints(),
					existing.loginExperience(),
					existing.allowAnyOrgM2m(),
					existing.showOrgPrompt(),
					existing.backchannelLogoutUri(),
					existing.backchannelLogoutSessionRequired(),
					timestamp
			));
			this.clientCache.evict(updated);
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
			this.clientCache.evict(updated);
			return new OAuth2ClientWithSecret(updated, rawSecret);
		});
	}

	void syncClientSecretHashAndEvict(UUID realmId, UUID id, String secretHash) {
		executeWrite(() -> {
			OAuth2Client existing = getById(realmId, id);
			OAuth2Client updated = clientRepository.save(existing.withClientSecretHash(secretHash, now()));
			this.clientCache.evict(updated);
			return updated;
		});
	}

	void evictClientCache(OAuth2Client client) {
		if (client != null) {
			this.clientCache.evict(client);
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
		return setEnabled(realmId, id, enabled, null);
	}

	public OAuth2Client setEnabled(
			UUID realmId,
			UUID id,
			boolean enabled,
			@Nullable BiConsumer<OAuth2Client, OAuth2Client> postWriteAction
	) {
		requireRealmId(realmId);
		requireId(id);
		return executeWrite(() -> {
			OAuth2Client existing = getById(realmId, id);
			OAuth2Client updated = existing.enabled() == enabled
					? existing
					: clientRepository.save(existing.withEnabled(enabled, now()));
			if (postWriteAction != null) {
				postWriteAction.accept(existing, updated);
			}
			if (updated != existing) {
				this.clientCache.evict(updated);
			}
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
			this.clientCache.evict(updated);
			return updated;
		});
	}

	public OAuth2Client updateClaimTemplates(UUID realmId, UUID id, List<ClaimTemplateRule> rules) {
		requireRealmId(realmId);
		requireId(id);
		List<ClaimTemplateRule> validatedRules = ClaimTemplateValidator.validate(rules);
		String json = ClaimTemplateCodec.toJson(validatedRules);
		return executeWrite(() -> {
			OAuth2Client existing = getById(realmId, id);
			Instant timestamp = now();
			if (this.clientQueryRepository != null) {
				this.clientQueryRepository.updateClaimTemplates(realmId, existing.id(), json, timestamp);
			}
			OAuth2Client updated = existing.withClaimTemplates(json, timestamp);
			this.clientCache.evict(updated);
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
			this.clientCache.evict(existing);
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
		OAuth2Client cached = this.clientCache.getById(realmId, id);
		if (cached != null) {
			return Optional.of(cached);
		}
		long version = this.clientCache.version();
		Optional<OAuth2Client> loaded = executeRead(() -> clientRepository.findByRealmIdAndId(realmId, id));
		loaded.ifPresent(client -> this.clientCache.putClientIfVersionMatches(client, version));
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
		OAuth2Client cached = this.clientCache.getByClientId(realmId, trimmed);
		if (cached != null) {
			return Optional.of(cached);
		}
		long version = this.clientCache.version();
		Optional<OAuth2Client> loaded = executeRead(() -> clientRepository.findByRealmIdAndClientId(realmId, trimmed));
		loaded.ifPresent(client -> this.clientCache.putClientIfVersionMatches(client, version));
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
		Set<String> cached = this.clientCache.getAllowedWebOrigins(realmId);
		if (cached != null) {
			return cached;
		}
		long version = this.clientCache.version();
		Set<String> loaded = Set.copyOf(
				executeRead(() -> this.clientQueryRepository.findAllowedWebOriginsByRealm(realmId)));
		this.clientCache.putAllowedWebOriginsIfVersionMatches(realmId, loaded, version);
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
		if (!OAuth2ClientSettingsValidator.isValidClientIdSyntax(trimmed)) {
			return false;
		}
		if (this.clientCache.getByClientId(realmId, trimmed) != null) {
			return true;
		}
		if (CacheInvalidationService.isInWriteTransaction()) {
			return this.clientRepository.existsByRealmIdAndClientId(realmId, trimmed);
		}
		Optional<Set<String>> knownSet = this.clientCache.getKnownClientIds(realmId);
		if (knownSet == null) {
			if (this.clientQueryRepository == null) {
				return executeRead(() -> this.clientRepository.existsByRealmIdAndClientId(realmId, trimmed));
			}
			long version = this.clientCache.version();
			List<String> clientIds = executeRead(
					() -> this.clientQueryRepository.findClientIdsByRealm(realmId, KNOWN_CLIENT_IDS_SET_LIMIT + 1));
			knownSet = clientIds.size() <= KNOWN_CLIENT_IDS_SET_LIMIT
					? Optional.of(Set.copyOf(clientIds))
					: Optional.empty();
			this.clientCache.putKnownClientIdsIfVersionMatches(realmId, knownSet, version);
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
		this.clientCache.clear();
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

	private static OAuth2Client applyValidatedSettings(
			OAuth2Client existing,
			String secretHash,
			ValidatedSettings validated,
			Instant timestamp
	) {
		return existing.withSettings(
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
				validated.backchannelLogoutUri(),
				validated.backchannelLogoutSessionRequired(),
				timestamp
		);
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

}
