package com.yigitucun.warden.idp.application;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import com.yigitucun.warden.idp.infrastructure.IdentityProviderRepository;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.realm.application.RealmService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class IdentityProviderService {

	public static final int MAX_DISPLAY_NAME_LENGTH = 100;
	public static final int MAX_CLIENT_ID_LENGTH = 255;
	public static final int MAX_SCOPES_LENGTH = 500;

	private final IdentityProviderRepository repository;
	private final RealmService realmService;
	private final KeyEncryptionService keyEncryptionService;
	private final Clock clock;

	@Autowired
	public IdentityProviderService(
			IdentityProviderRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService
	) {
		this(repository, realmService, keyEncryptionService, Clock.systemUTC());
	}

	IdentityProviderService(
			IdentityProviderRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			Clock clock
	) {
		this.repository = repository;
		this.realmService = realmService;
		this.keyEncryptionService = keyEncryptionService;
		this.clock = clock;
	}

	public List<IdentityProvider> findAllByRealm(UUID realmId) {
		requireRealmId(realmId);
		return this.repository.findAllByRealmId(realmId);
	}

	public List<IdentityProvider> findEnabledByRealm(UUID realmId) {
		requireRealmId(realmId);
		return this.repository.findEnabledByRealmId(realmId);
	}

	public Optional<IdentityProvider> findById(UUID realmId, UUID id) {
		requireRealmId(realmId);
		if (id == null) {
			return Optional.empty();
		}
		return this.repository.findByRealmIdAndId(realmId, id);
	}

	public IdentityProvider getById(UUID realmId, UUID id) {
		requireRealmId(realmId);
		requireProviderId(id);
		return this.repository.findByRealmIdAndId(realmId, id)
				.orElseThrow(() -> new IdentityProviderNotFoundException("Identity provider not found: " + id));
	}

	public Optional<IdentityProvider> findByAlias(UUID realmId, String alias) {
		requireRealmId(realmId);
		if (alias == null || alias.isBlank()) {
			return Optional.empty();
		}
		return this.repository.findByRealmIdAndAlias(realmId, alias.trim().toLowerCase(Locale.ROOT));
	}

	public IdentityProvider getByAlias(UUID realmId, String alias) {
		return findByAlias(realmId, alias)
				.orElseThrow(() -> new IdentityProviderNotFoundException("Identity provider not found: " + alias));
	}

	@Transactional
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
		requireRealmId(realmId);
		if (providerType == null) {
			throw new IllegalArgumentException("Identity provider type is required");
		}
		this.realmService.getById(realmId);

		String normalizedDisplayName = normalizeDisplayName(displayName, providerType);
		String normalizedClientId = normalizeClientId(clientId);
		if (rawClientSecret == null || rawClientSecret.isBlank()) {
			throw new IllegalArgumentException("Client secret is required");
		}
		String normalizedScopes = normalizeScopes(scopes, providerType);

		if (this.repository.findByRealmIdAndAlias(realmId, providerType.alias()).isPresent()) {
			throw new IdentityProviderAlreadyExistsException(
					"Identity provider already configured for realm: " + providerType.alias());
		}

		String encryptedSecret = this.keyEncryptionService.encrypt(rawClientSecret);
		Instant now = now();
		IdentityProvider toInsert = new IdentityProvider(
				UUID.randomUUID(),
				realmId,
				providerType,
				providerType.alias(),
				normalizedDisplayName,
				enabled,
				normalizedClientId,
				encryptedSecret,
				normalizedScopes,
				autoCreateUsers,
				now,
				now
		);
		try {
			return this.repository.insert(toInsert);
		}
		catch (DuplicateKeyException ex) {
			throw new IdentityProviderAlreadyExistsException(
					"Identity provider already configured for realm: " + providerType.alias(), ex);
		}
	}

	@Transactional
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

		String normalizedDisplayName = normalizeDisplayName(displayName, existing.providerType());
		String normalizedClientId = normalizeClientId(clientId);
		String normalizedScopes = normalizeScopes(scopes, existing.providerType());
		String encryptedSecret = (rawClientSecret != null && !rawClientSecret.isEmpty())
				? this.keyEncryptionService.encrypt(rawClientSecret)
				: existing.encryptedClientSecret();

		IdentityProvider updated = new IdentityProvider(
				existing.id(),
				existing.realmId(),
				existing.providerType(),
				existing.alias(),
				normalizedDisplayName,
				existing.enabled(),
				normalizedClientId,
				encryptedSecret,
				normalizedScopes,
				autoCreateUsers,
				existing.createdAt(),
				now()
		);
		return this.repository.update(updated);
	}

	@Transactional
	public IdentityProvider setEnabled(UUID realmId, UUID id, boolean enabled) {
		requireRealmId(realmId);
		requireProviderId(id);
		IdentityProvider existing = getById(realmId, id);
		if (existing.enabled() == enabled) {
			return existing;
		}
		return this.repository.update(existing.withEnabled(enabled, now()));
	}

	@Transactional
	public void delete(UUID realmId, UUID id) {
		requireRealmId(realmId);
		requireProviderId(id);
		IdentityProvider existing = getById(realmId, id);
		this.repository.deleteByRealmIdAndId(realmId, existing.id());
	}

	public String decryptClientSecret(IdentityProvider provider) {
		if (provider == null || !provider.hasClientSecret()) {
			throw new IllegalArgumentException("Identity provider has no client secret configured");
		}
		return this.keyEncryptionService.decrypt(provider.encryptedClientSecret());
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static String normalizeDisplayName(String displayName, IdentityProviderType type) {
		if (displayName == null || displayName.isBlank()) {
			return type.defaultDisplayName();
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

	private static String normalizeScopes(String scopes, IdentityProviderType type) {
		if (scopes == null || scopes.isBlank()) {
			return type.defaultScopes();
		}
		String collapsed = String.join(" ", scopes.trim().split("[\\s,]+"));
		if (collapsed.isEmpty()) {
			return type.defaultScopes();
		}
		if (collapsed.length() > MAX_SCOPES_LENGTH) {
			throw new IllegalArgumentException("Scopes must not exceed " + MAX_SCOPES_LENGTH + " characters");
		}
		return collapsed;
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
