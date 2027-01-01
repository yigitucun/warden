package com.yigitucun.warden.resourceserver.application;

import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.domain.WardenSystemScopes;
import com.yigitucun.warden.resourceserver.domain.ApiAccessChannel;
import com.yigitucun.warden.resourceserver.domain.ClientApiAccess;
import com.yigitucun.warden.resourceserver.domain.ResourceServer;
import com.yigitucun.warden.resourceserver.domain.ResourceServerScope;
import com.yigitucun.warden.resourceserver.infrastructure.ClientApiAccessRepository;
import com.yigitucun.warden.resourceserver.infrastructure.ResourceServerQueryRepository;
import com.yigitucun.warden.resourceserver.infrastructure.ResourceServerRepository;
import com.yigitucun.warden.resourceserver.infrastructure.ResourceServerScopeRepository;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import com.yigitucun.warden.resourceserver.infrastructure.ResourceServerRuntimeHints;
import org.springframework.context.annotation.ImportRuntimeHints;

@ImportRuntimeHints(ResourceServerRuntimeHints.class)
@Service
public class ResourceServerService {

	public static final int DEFAULT_PAGE_SIZE = 25;
	public static final int MAX_PAGE_SIZE = 100;
	public static final int MAX_ACCESS_TOKEN_TTL_SECONDS = 86_400 * 30;

	private static final Pattern NON_URI_IDENTIFIER_PATTERN =
			Pattern.compile("^[A-Za-z0-9][A-Za-z0-9:._/~-]*$");
	private static final Pattern SCOPE_NAME_PATTERN =
			Pattern.compile("^[A-Za-z0-9:._-]{1,128}$");
	private static final Set<String> BLOCKED_IDENTIFIER_SCHEMES =
			Set.of("javascript", "data", "vbscript");
	private static final String RESERVED_OPENID_SCOPE = "openid";

	private final ResourceServerRepository resourceServerRepository;
	private final ResourceServerScopeRepository scopeRepository;
	private final ClientApiAccessRepository clientApiAccessRepository;
	private final ResourceServerQueryRepository queryRepository;
	private final OAuth2ClientService clientService;
	private final Clock clock;

	@Autowired
	public ResourceServerService(
			ResourceServerRepository resourceServerRepository,
			ResourceServerScopeRepository scopeRepository,
			ClientApiAccessRepository clientApiAccessRepository,
			ResourceServerQueryRepository queryRepository,
			OAuth2ClientService clientService
	) {
		this(
				resourceServerRepository,
				scopeRepository,
				clientApiAccessRepository,
				queryRepository,
				clientService,
				Clock.systemUTC()
		);
	}

	public ResourceServerService(
			ResourceServerRepository resourceServerRepository,
			ResourceServerScopeRepository scopeRepository,
			ClientApiAccessRepository clientApiAccessRepository,
			ResourceServerQueryRepository queryRepository,
			OAuth2ClientService clientService,
			Clock clock
	) {
		this.resourceServerRepository = resourceServerRepository;
		this.scopeRepository = scopeRepository;
		this.clientApiAccessRepository = clientApiAccessRepository;
		this.queryRepository = queryRepository;
		this.clientService = clientService;
		this.clock = clock;
	}

	@Transactional
	public ResourceServer create(
			UUID realmId,
			String identifier,
			String name,
			@Nullable String description,
			@Nullable Integer accessTokenTtlSeconds,
			boolean enabled
	) {
		requireRealmId(realmId);
		String validIdentifier = validateIdentifier(identifier);
		String validName = validateName(name);
		String validDescription = normalizeDescription(description);
		validateTtl(accessTokenTtlSeconds);

		if (this.resourceServerRepository.existsByRealmIdAndIdentifier(realmId, validIdentifier)) {
			throw new ResourceServerAlreadyExistsException(
					"Resource server already exists for identifier: " + validIdentifier);
		}
		Instant now = Instant.now(this.clock);
		ResourceServer toSave = ResourceServer.create(
				realmId,
				validIdentifier,
				validName,
				validDescription,
				accessTokenTtlSeconds,
				enabled,
				now
		);
		try {
			return this.resourceServerRepository.save(toSave);
		}
		catch (DuplicateKeyException ex) {
			throw new ResourceServerAlreadyExistsException(
					"Resource server already exists for identifier: " + validIdentifier);
		}
	}

	@Transactional
	public ResourceServer update(
			UUID realmId,
			UUID id,
			String name,
			@Nullable String description,
			@Nullable Integer accessTokenTtlSeconds,
			boolean enabled
	) {
		ResourceServer existing = getById(realmId, id);
		String validName = validateName(name);
		String validDescription = normalizeDescription(description);
		validateTtl(accessTokenTtlSeconds);
		Instant now = Instant.now(this.clock);
		return this.resourceServerRepository.save(
				existing.withUpdated(validName, validDescription, accessTokenTtlSeconds, enabled, now)
		);
	}

	public void assertIdentifierUnchanged(ResourceServer existing, @Nullable String requestedIdentifier) {
		if (requestedIdentifier == null || requestedIdentifier.isBlank()) {
			return;
		}
		String trimmed = requestedIdentifier.trim();
		if (!existing.identifier().equals(trimmed)) {
			throw new IllegalArgumentException(
					"Resource server identifier cannot be modified after creation");
		}
	}

	@Transactional
	public ResourceServer setEnabled(UUID realmId, UUID id, boolean enabled) {
		ResourceServer existing = getById(realmId, id);
		if (existing.enabled() == enabled) {
			return existing;
		}
		return this.resourceServerRepository.save(existing.withEnabled(enabled, Instant.now(this.clock)));
	}

	@Transactional
	public void delete(UUID realmId, UUID id) {
		ResourceServer existing = getById(realmId, id);
		this.resourceServerRepository.delete(existing);
	}

	@Transactional(readOnly = true)
	public ResourceServer getById(UUID realmId, UUID id) {
		requireRealmId(realmId);
		if (id == null) {
			throw new ResourceServerNotFoundException("Resource server not found");
		}
		return this.resourceServerRepository.findByRealmIdAndId(realmId, id)
				.orElseThrow(() -> new ResourceServerNotFoundException("Resource server not found: " + id));
	}

	@Transactional(readOnly = true)
	public Optional<ResourceServer> findById(UUID realmId, UUID id) {
		requireRealmId(realmId);
		if (id == null) {
			return Optional.empty();
		}
		return this.resourceServerRepository.findByRealmIdAndId(realmId, id);
	}

	@Transactional(readOnly = true)
	public Optional<ResourceServer> findByIdentifier(UUID realmId, String identifier) {
		requireRealmId(realmId);
		if (identifier == null || identifier.isBlank()) {
			return Optional.empty();
		}
		return this.resourceServerRepository.findByRealmIdAndIdentifier(realmId, identifier.trim());
	}

	@Transactional(readOnly = true)
	public List<ResourceServer> findAllByRealm(UUID realmId) {
		requireRealmId(realmId);
		return this.resourceServerRepository.findAllByRealmIdOrderByNameAsc(realmId);
	}

	@Transactional(readOnly = true)
	public ResourceServerPage findPageByRealm(UUID realmId, @Nullable String searchQuery, int page, int size) {
		requireRealmId(realmId);
		int safeSize = Math.max(1, Math.min(size <= 0 ? DEFAULT_PAGE_SIZE : size, MAX_PAGE_SIZE));
		int safePage = Math.max(0, page);
		String trimmedQuery = searchQuery == null ? "" : searchQuery.trim();
		long totalItems = this.queryRepository.countByRealm(realmId, trimmedQuery);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		if (totalPages > 0 && safePage >= totalPages) {
			safePage = totalPages - 1;
		}
		int offset = safePage * safeSize;
		List<ResourceServerSummary> items = totalItems == 0
				? List.of()
				: this.queryRepository.findPageByRealm(realmId, trimmedQuery, safeSize, offset);
		return new ResourceServerPage(
				items,
				safePage,
				safeSize,
				totalItems,
				totalPages,
				safePage > 0,
				safePage + 1 < totalPages
		);
	}

	@Transactional(readOnly = true)
	public List<ResourceServerScope> findScopes(UUID realmId, UUID resourceServerId) {
		getById(realmId, resourceServerId);
		return this.scopeRepository.findAllByRealmIdAndResourceServerIdOrderByNameAsc(realmId, resourceServerId);
	}

	@Transactional(readOnly = true)
	public List<ResourceServerScope> findAllScopesByRealm(UUID realmId) {
		requireRealmId(realmId);
		return this.scopeRepository.findAllByRealmIdOrderByNameAsc(realmId);
	}

	@Transactional
	public ResourceServerScope addScope(
			UUID realmId,
			UUID resourceServerId,
			String name,
			@Nullable String description
	) {
		ResourceServer server = getById(realmId, resourceServerId);
		String validScope = validateScopeName(name);
		String validDescription = normalizeDescription(description);
		if (this.scopeRepository.existsByRealmIdAndResourceServerIdAndName(realmId, server.id(), validScope)) {
			throw new ResourceServerScopeAlreadyExistsException(
					"Scope '" + validScope + "' already exists on resource server " + server.identifier());
		}
		ResourceServerScope toSave = ResourceServerScope.create(
				realmId,
				server.id(),
				validScope,
				validDescription,
				Instant.now(this.clock)
		);
		try {
			return this.scopeRepository.save(toSave);
		}
		catch (DuplicateKeyException ex) {
			throw new ResourceServerScopeAlreadyExistsException(
					"Scope '" + validScope + "' already exists on resource server " + server.identifier());
		}
	}

	@Transactional
	public ResourceServerScope deleteScope(UUID realmId, UUID resourceServerId, UUID scopeId) {
		getById(realmId, resourceServerId);
		if (scopeId == null) {
			throw new ResourceServerScopeNotFoundException("Resource server scope not found");
		}
		ResourceServerScope scope = this.scopeRepository
				.findByRealmIdAndResourceServerIdAndId(realmId, resourceServerId, scopeId)
				.orElseThrow(() -> new ResourceServerScopeNotFoundException(
						"Resource server scope not found: " + scopeId));
		this.scopeRepository.delete(scope);
		this.queryRepository.pruneScopeFromClientAccess(
				realmId, resourceServerId, scope.name(), Instant.now(this.clock));
		return scope;
	}

	@Transactional
	public ResourceServerScope deleteScopeByName(UUID realmId, UUID resourceServerId, String scopeName) {
		getById(realmId, resourceServerId);
		if (scopeName == null || scopeName.isBlank()) {
			throw new ResourceServerScopeNotFoundException("Resource server scope not found");
		}
		String trimmed = scopeName.trim();
		ResourceServerScope scope = this.scopeRepository
				.findByRealmIdAndResourceServerIdAndName(realmId, resourceServerId, trimmed)
				.orElseThrow(() -> new ResourceServerScopeNotFoundException(
						"Resource server scope not found: " + trimmed));
		this.scopeRepository.delete(scope);
		this.queryRepository.pruneScopeFromClientAccess(
				realmId, resourceServerId, scope.name(), Instant.now(this.clock));
		return scope;
	}

	@Transactional(readOnly = true)
	public List<ClientApiAccessView> findClientApiAccessViews(UUID realmId, UUID clientId) {
		requireRealmId(realmId);
		OAuth2Client client = this.clientService.getById(realmId, clientId);
		boolean userDelegatedSupported = supportsUserDelegated(client);
		boolean clientM2mSupported = supportsClientM2m(client);

		List<ResourceServer> servers = this.resourceServerRepository.findAllByRealmIdOrderByNameAsc(realmId);
		if (servers.isEmpty()) {
			return List.of();
		}

		Map<UUID, List<ResourceServerScope>> scopesByServer = new HashMap<>();
		for (ResourceServerScope scope : this.scopeRepository.findAllByRealmIdOrderByNameAsc(realmId)) {
			scopesByServer.computeIfAbsent(scope.resourceServerId(), ignored -> new ArrayList<>()).add(scope);
		}

		Map<UUID, ClientApiAccess> userGrants = new HashMap<>();
		Map<UUID, ClientApiAccess> m2mGrants = new HashMap<>();
		for (ClientApiAccess grant : this.clientApiAccessRepository.findAllByRealmIdAndRegisteredClientId(realmId, client.id())) {
			if (grant.accessChannel() == ApiAccessChannel.USER_DELEGATED) {
				userGrants.put(grant.resourceServerId(), grant);
			}
			else if (grant.accessChannel() == ApiAccessChannel.CLIENT_M2M) {
				m2mGrants.put(grant.resourceServerId(), grant);
			}
		}

		List<ClientApiAccessView> views = new ArrayList<>(servers.size());
		for (ResourceServer server : servers) {
			List<ResourceServerScope> definedScopes = scopesByServer.getOrDefault(server.id(), List.of());
			Set<String> definedNames = new LinkedHashSet<>();
			for (ResourceServerScope scope : definedScopes) {
				definedNames.add(scope.name());
			}
			ClientApiAccess userGrant = userGrants.get(server.id());
			ClientApiAccess m2mGrant = m2mGrants.get(server.id());

			boolean userEnabled = userGrant != null && userGrant.enabled();
			List<String> userScopes = userEnabled
					? filterAndSort(userGrant.allowedScopes(), definedNames)
					: List.of();

			boolean m2mEnabled = m2mGrant != null && m2mGrant.enabled();
			List<String> m2mScopes = m2mEnabled
					? filterAndSort(m2mGrant.allowedScopes(), definedNames)
					: List.of();

			views.add(new ClientApiAccessView(
					server,
					definedScopes,
					userDelegatedSupported,
					userEnabled,
					userScopes,
					clientM2mSupported,
					m2mEnabled,
					m2mScopes
			));
		}
		return views;
	}

	@Transactional(readOnly = true)
	public List<ClientApiAccess> findAllClientApiAccessByRealm(UUID realmId) {
		requireRealmId(realmId);
		return this.clientApiAccessRepository.findAllByRealmId(realmId);
	}

	@Transactional(readOnly = true)
	public List<ClientApiAccess> findClientApiAccessByClient(UUID realmId, UUID clientId) {
		requireRealmId(realmId);
		this.clientService.getById(realmId, clientId);
		return this.clientApiAccessRepository.findAllByRealmIdAndRegisteredClientId(realmId, clientId);
	}

	@Transactional
	public ClientApiAccess updateClientChannelAccess(
			UUID realmId,
			UUID clientId,
			UUID resourceServerId,
			ApiAccessChannel channel,
			boolean enabled,
			@Nullable List<String> allowedScopes
	) {
		requireRealmId(realmId);
		if (channel == null) {
			throw new IllegalArgumentException("API access channel must not be null");
		}
		OAuth2Client client = this.clientService.getById(realmId, clientId);
		ResourceServer server = getById(realmId, resourceServerId);

		List<String> requestedScopes = normalizeScopeList(allowedScopes);
		if (channel == ApiAccessChannel.USER_DELEGATED && !supportsUserDelegated(client)) {
			if (enabled || !requestedScopes.isEmpty()) {
				throw new IllegalArgumentException(
						"Client does not support authorization_code grant for user-delegated API access");
			}
		}
		else if (channel == ApiAccessChannel.CLIENT_M2M && !supportsClientM2m(client)) {
			if (enabled || !requestedScopes.isEmpty()) {
				throw new IllegalArgumentException(
						"Client does not support client_credentials grant for M2M API access");
			}
		}

		List<String> effectiveScopes = List.of();
		if (enabled && !requestedScopes.isEmpty()) {
			Set<String> definedNames = new LinkedHashSet<>();
			for (ResourceServerScope defined : this.scopeRepository
					.findAllByRealmIdAndResourceServerIdOrderByNameAsc(realmId, server.id())) {
				definedNames.add(defined.name());
			}
			for (String scope : requestedScopes) {
				if (!definedNames.contains(scope)) {
					throw new IllegalArgumentException(
							"Scope '" + scope + "' is not defined on resource server " + server.identifier());
				}
			}
			effectiveScopes = requestedScopes;
		}
		else if (!enabled && !requestedScopes.isEmpty()) {
			effectiveScopes = List.of();
		}

		Instant now = Instant.now(this.clock);
		Optional<ClientApiAccess> existingOpt = this.clientApiAccessRepository
				.findByRealmIdAndRegisteredClientIdAndResourceServerIdAndAccessChannel(
						realmId, client.id(), server.id(), channel);
		if (existingOpt.isPresent()) {
			return this.clientApiAccessRepository.save(
					existingOpt.get().withGrant(enabled, effectiveScopes, now));
		}
		return this.clientApiAccessRepository.save(
				ClientApiAccess.create(realmId, client.id(), server.id(), channel, enabled, effectiveScopes, now));
	}

	@Transactional
	public void updateClientApiAccess(
			UUID realmId,
			UUID clientId,
			UUID resourceServerId,
			boolean userDelegatedEnabled,
			@Nullable List<String> userDelegatedScopes,
			boolean clientM2mEnabled,
			@Nullable List<String> clientM2mScopes
	) {
		OAuth2Client client = this.clientService.getById(realmId, clientId);
		ResourceServer server = getById(realmId, resourceServerId);

		List<String> normalizedUserScopes = normalizeScopeList(userDelegatedScopes);
		List<String> normalizedM2mScopes = normalizeScopeList(clientM2mScopes);

		if (supportsUserDelegated(client) || userDelegatedEnabled || !normalizedUserScopes.isEmpty()) {
			updateClientChannelAccess(
					realmId,
					client.id(),
					server.id(),
					ApiAccessChannel.USER_DELEGATED,
					userDelegatedEnabled,
					normalizedUserScopes
			);
		}
		if (supportsClientM2m(client) || clientM2mEnabled || !normalizedM2mScopes.isEmpty()) {
			updateClientChannelAccess(
					realmId,
					client.id(),
					server.id(),
					ApiAccessChannel.CLIENT_M2M,
					clientM2mEnabled,
					normalizedM2mScopes
			);
		}
	}

	@Transactional(readOnly = true)
	public ValidatedResourceTarget validateAuthorizationTarget(
			UUID realmId,
			UUID clientId,
			ApiAccessChannel channel,
			List<String> requestedResources
	) {
		requireRealmId(realmId);
		if (clientId == null || channel == null || requestedResources == null || requestedResources.isEmpty()) {
			throw new InvalidResourceTargetException("Invalid resource target request");
		}

		List<ClientApiAccess> clientGrants =
				this.clientApiAccessRepository.findAllByRealmIdAndRegisteredClientId(realmId, clientId);
		Map<UUID, ClientApiAccess> grantsByServerId = new HashMap<>();
		for (ClientApiAccess grant : clientGrants) {
			if (grant.accessChannel() == channel && grant.enabled()) {
				grantsByServerId.put(grant.resourceServerId(), grant);
			}
		}

		List<String> audiences = new ArrayList<>(requestedResources.size());
		Set<String> allowedApiScopes = new LinkedHashSet<>();
		Integer minTtl = null;

		for (String rawIdentifier : requestedResources) {
			String canonical = normalizeRequestedResourceIdentifier(rawIdentifier);
			ResourceServer server = this.resourceServerRepository
					.findByRealmIdAndIdentifier(realmId, canonical)
					.filter(ResourceServer::enabled)
					.orElseThrow(() -> new InvalidResourceTargetException(
							"Resource server is unknown or disabled: " + canonical));

			ClientApiAccess grant = grantsByServerId.get(server.id());
			if (grant == null) {
				throw new InvalidResourceTargetException(
						"Client is not authorized for resource server '" + canonical + "' on channel " + channel);
			}

			Set<String> definedNames = new LinkedHashSet<>();
			for (ResourceServerScope scope : this.scopeRepository
					.findAllByRealmIdAndResourceServerIdOrderByNameAsc(realmId, server.id())) {
				definedNames.add(scope.name());
			}
			for (String allowed : grant.allowedScopes()) {
				if (definedNames.contains(allowed)) {
					allowedApiScopes.add(allowed);
				}
			}

			audiences.add(server.identifier());
			if (server.accessTokenTtlSeconds() != null) {
				minTtl = minTtl == null
						? server.accessTokenTtlSeconds()
						: Math.min(minTtl, server.accessTokenTtlSeconds());
			}
		}

		return new ValidatedResourceTarget(
				Collections.unmodifiableList(audiences),
				Collections.unmodifiableSet(allowedApiScopes),
				minTtl
		);
	}

	@Transactional(readOnly = true)
	public Map<String, String> findScopeDescriptionsForResources(UUID realmId, List<String> resourceIdentifiers) {
		requireRealmId(realmId);
		if (resourceIdentifiers == null || resourceIdentifiers.isEmpty()) {
			return Map.of();
		}
		Map<String, String> descriptions = new LinkedHashMap<>();
		for (String identifier : resourceIdentifiers) {
			if (identifier == null || identifier.isBlank()) {
				continue;
			}
			Optional<ResourceServer> serverOpt =
					this.resourceServerRepository.findByRealmIdAndIdentifier(realmId, identifier.trim());
			if (serverOpt.isEmpty()) {
				continue;
			}
			for (ResourceServerScope scope : this.scopeRepository
					.findAllByRealmIdAndResourceServerIdOrderByNameAsc(realmId, serverOpt.get().id())) {
				if (scope.description() != null && !scope.description().isBlank()) {
					descriptions.putIfAbsent(scope.name(), scope.description());
				}
			}
		}
		return descriptions;
	}

	public static boolean supportsUserDelegated(OAuth2Client client) {
		return client.grantTypes().contains(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE);
	}

	public static boolean supportsClientM2m(OAuth2Client client) {
		return client.grantTypes().contains(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS);
	}

	public static String validateIdentifier(String raw) {
		if (raw == null || raw.isBlank()) {
			throw new IllegalArgumentException("Resource server identifier must not be blank");
		}
		String trimmed = raw.trim();
		if (trimmed.length() > ResourceServer.MAX_IDENTIFIER_LENGTH) {
			throw new IllegalArgumentException(
					"Resource server identifier must not exceed " + ResourceServer.MAX_IDENTIFIER_LENGTH + " characters");
		}
		assertNoWhitespaceControlOrFragment(trimmed, "Resource server identifier");

		if (trimmed.contains("://")) {
			URI uri;
			try {
				uri = URI.create(trimmed);
			}
			catch (IllegalArgumentException ex) {
				throw new IllegalArgumentException("Resource server identifier must be a valid URI", ex);
			}
			String scheme = uri.getScheme();
			if (scheme == null || scheme.isBlank()) {
				throw new IllegalArgumentException("Resource server identifier URI must include a scheme");
			}
			String lowerScheme = scheme.toLowerCase(Locale.ROOT);
			if (BLOCKED_IDENTIFIER_SCHEMES.contains(lowerScheme)) {
				throw new IllegalArgumentException("Resource server identifier scheme is not allowed: " + scheme);
			}
			if (uri.getHost() == null || uri.getHost().isBlank()) {
				throw new IllegalArgumentException("Resource server identifier URI must include a host");
			}
			if (uri.getFragment() != null) {
				throw new IllegalArgumentException("Resource server identifier must not contain a fragment");
			}
			return trimmed;
		}

		String lower = trimmed.toLowerCase(Locale.ROOT);
		for (String blocked : BLOCKED_IDENTIFIER_SCHEMES) {
			if (lower.startsWith(blocked + ":")) {
				throw new IllegalArgumentException("Resource server identifier scheme is not allowed");
			}
		}
		if (lower.startsWith(WardenSystemScopes.RESERVED_SCOPE_PREFIX) || lower.startsWith("urn:warden:")) {
			throw new IllegalArgumentException("Resource server identifier prefix 'warden:' is reserved for Warden system APIs");
		}
		if (!NON_URI_IDENTIFIER_PATTERN.matcher(trimmed).matches()) {
			throw new IllegalArgumentException(
					"Resource server identifier contains invalid characters");
		}
		return trimmed;
	}

	public static String validateScopeName(String raw) {
		if (raw == null || raw.isBlank()) {
			throw new IllegalArgumentException("Scope name must not be blank");
		}
		String trimmed = raw.trim();
		if (!SCOPE_NAME_PATTERN.matcher(trimmed).matches()) {
			throw new IllegalArgumentException(
					"Scope name must match [A-Za-z0-9:._-]+ and be at most " + ResourceServerScope.MAX_NAME_LENGTH + " characters");
		}
		if (RESERVED_OPENID_SCOPE.equals(trimmed)) {
			throw new IllegalArgumentException("Scope 'openid' is reserved for OpenID Connect");
		}
		if (trimmed.toLowerCase(Locale.ROOT).startsWith(WardenSystemScopes.RESERVED_SCOPE_PREFIX)) {
			throw new IllegalArgumentException("Scope prefix 'warden:' is reserved for Warden system APIs");
		}
		return trimmed;
	}

	private static String normalizeRequestedResourceIdentifier(String raw) {
		if (raw == null || raw.isBlank()) {
			throw new InvalidResourceTargetException("Resource parameter must not be blank");
		}
		String trimmed = raw.trim();
		if (trimmed.length() > ResourceServer.MAX_IDENTIFIER_LENGTH) {
			throw new InvalidResourceTargetException("Resource parameter exceeds maximum length");
		}
		for (int i = 0; i < trimmed.length(); i++) {
			char ch = trimmed.charAt(i);
			if (ch <= 0x20 || ch == 0x7F || ch == '#' || Character.isWhitespace(ch)) {
				throw new InvalidResourceTargetException("Malformed resource parameter");
			}
		}
		return trimmed;
	}

	private static void assertNoWhitespaceControlOrFragment(String value, String label) {
		for (int i = 0; i < value.length(); i++) {
			char ch = value.charAt(i);
			if (ch <= 0x20 || ch == 0x7F || Character.isWhitespace(ch)) {
				throw new IllegalArgumentException(label + " must not contain whitespace or control characters");
			}
			if (ch == '#') {
				throw new IllegalArgumentException(label + " must not contain a fragment (#)");
			}
		}
	}

	private static String validateName(String raw) {
		if (raw == null || raw.isBlank()) {
			throw new IllegalArgumentException("Resource server name must not be blank");
		}
		String trimmed = raw.trim();
		if (trimmed.length() > ResourceServer.MAX_NAME_LENGTH) {
			throw new IllegalArgumentException(
					"Resource server name must not exceed " + ResourceServer.MAX_NAME_LENGTH + " characters");
		}
		return trimmed;
	}

	private static @Nullable String normalizeDescription(@Nullable String raw) {
		if (raw == null || raw.isBlank()) {
			return null;
		}
		String trimmed = raw.trim();
		if (trimmed.length() > ResourceServer.MAX_DESCRIPTION_LENGTH) {
			throw new IllegalArgumentException(
					"Description must not exceed " + ResourceServer.MAX_DESCRIPTION_LENGTH + " characters");
		}
		return trimmed;
	}

	private static void validateTtl(@Nullable Integer ttlSeconds) {
		if (ttlSeconds == null) {
			return;
		}
		if (ttlSeconds <= 0 || ttlSeconds > MAX_ACCESS_TOKEN_TTL_SECONDS) {
			throw new IllegalArgumentException(
					"Access token TTL override must be between 1 and " + MAX_ACCESS_TOKEN_TTL_SECONDS + " seconds");
		}
	}

	private static List<String> normalizeScopeList(@Nullable List<String> scopes) {
		if (scopes == null || scopes.isEmpty()) {
			return List.of();
		}
		Set<String> deduplicated = new LinkedHashSet<>();
		for (String scope : scopes) {
			if (scope == null || scope.isBlank()) {
				continue;
			}
			deduplicated.add(scope.trim());
		}
		List<String> sorted = new ArrayList<>(deduplicated);
		sorted.sort(Comparator.naturalOrder());
		return List.copyOf(sorted);
	}

	private static List<String> filterAndSort(List<String> granted, Set<String> definedNames) {
		if (granted == null || granted.isEmpty()) {
			return List.of();
		}
		List<String> filtered = new ArrayList<>();
		for (String scope : granted) {
			if (definedNames.contains(scope)) {
				filtered.add(scope);
			}
		}
		filtered.sort(Comparator.naturalOrder());
		return List.copyOf(filtered);
	}

	private static void requireRealmId(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("realmId must not be null");
		}
	}

}
