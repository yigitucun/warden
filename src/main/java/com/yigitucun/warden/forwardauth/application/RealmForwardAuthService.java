package com.yigitucun.warden.forwardauth.application;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashSet;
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
import com.yigitucun.warden.forwardauth.domain.RealmForwardAuth;
import com.yigitucun.warden.forwardauth.infrastructure.RealmForwardAuthRepository;
import com.yigitucun.warden.realm.application.RealmService;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class RealmForwardAuthService {

	private static final long CACHE_MAX_SIZE = 500;
	private static final Duration CACHE_TTL = Duration.ofMinutes(2);
	private static final String CACHE_NAME = "realm-forward-auth";
	private static final int MAX_HOST_LENGTH = 253;
	private static final int MAX_ALLOWED_HOSTS = 200;
	private static final int MAX_RETURN_URL_LENGTH = 2048;

	private static final Pattern HOSTNAME_PATTERN = Pattern.compile(
			"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$");
	private static final Pattern WILDCARD_HOST_PATTERN = Pattern.compile(
			"^\\*\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$");

	private final RealmForwardAuthRepository repository;
	private final RealmService realmService;
	private final Clock clock;
	private final CacheInvalidationService cacheInvalidationService;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;
	private final AtomicLong cacheVersion = new AtomicLong();
	private final Cache<UUID, RealmForwardAuth> cacheByRealmId = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.build();

	@Autowired
	public RealmForwardAuthService(
			RealmForwardAuthRepository repository,
			RealmService realmService,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(repository, realmService, Clock.systemUTC(), cacheInvalidationService, transactionManager);
	}

	public RealmForwardAuthService(
			RealmForwardAuthRepository repository,
			RealmService realmService,
			CacheInvalidationService cacheInvalidationService
	) {
		this(repository, realmService, Clock.systemUTC(), cacheInvalidationService, null);
	}

	public RealmForwardAuthService(RealmForwardAuthRepository repository, RealmService realmService) {
		this(repository, realmService, Clock.systemUTC(), CacheInvalidationService.noop(), null);
	}

	public RealmForwardAuthService(RealmForwardAuthRepository repository, RealmService realmService, Clock clock) {
		this(repository, realmService, clock, CacheInvalidationService.noop(), null);
	}

	public RealmForwardAuthService(
			RealmForwardAuthRepository repository,
			RealmService realmService,
			Clock clock,
			CacheInvalidationService cacheInvalidationService
	) {
		this(repository, realmService, clock, cacheInvalidationService, null);
	}

	public RealmForwardAuthService(
			RealmForwardAuthRepository repository,
			RealmService realmService,
			Clock clock,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this.repository = repository;
		this.realmService = realmService;
		this.clock = clock;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
		this.cacheInvalidationService.register(CACHE_NAME, this::handleRemoteInvalidation);
	}

	public RealmForwardAuth getOrDefaults(UUID realmId) {
		requireRealmId(realmId);
		if (CacheInvalidationService.isInWriteTransaction()) {
			return this.repository.findByRealmId(realmId)
					.orElseGet(() -> RealmForwardAuth.defaults(realmId));
		}
		RealmForwardAuth cached = this.cacheByRealmId.getIfPresent(realmId);
		if (cached != null) {
			return cached;
		}
		long version = this.cacheVersion.get();
		RealmForwardAuth resolved = executeRead(() -> this.repository.findByRealmId(realmId)
				.orElseGet(() -> RealmForwardAuth.defaults(realmId)));
		if (this.cacheVersion.get() == version) {
			this.cacheByRealmId.put(realmId, resolved);
		}
		return resolved;
	}

	public Optional<RealmForwardAuth> findByRealmId(UUID realmId) {
		RealmForwardAuth config = getOrDefaults(realmId);
		return config.updatedAt() != null ? Optional.of(config) : Optional.empty();
	}

	public RealmForwardAuth save(UUID realmId, boolean enabled, List<String> rawAllowedHosts) {
		requireRealmId(realmId);
		List<String> normalizedHosts = normalizeAndValidateAllowedHosts(rawAllowedHosts);
		if (enabled && normalizedHosts.isEmpty()) {
			throw new IllegalArgumentException("At least one allowed host is required when Forward Auth is enabled");
		}

		return executeWrite(() -> {
			this.realmService.getById(realmId);
			RealmForwardAuth toSave = new RealmForwardAuth(realmId, enabled, normalizedHosts, now());
			RealmForwardAuth saved = this.repository.save(toSave);
			evict(realmId);
			return saved;
		});
	}

	public static List<String> parseAllowedHostsText(@Nullable String rawText) {
		if (rawText == null || rawText.isBlank()) {
			return List.of();
		}
		String[] tokens = rawText.split("[\\r\\n,]+");
		List<String> result = new ArrayList<>();
		for (String token : tokens) {
			String trimmed = token.trim();
			if (!trimmed.isEmpty()) {
				result.add(trimmed);
			}
		}
		return result;
	}

	public static List<String> normalizeAndValidateAllowedHosts(@Nullable List<String> rawHosts) {
		if (rawHosts == null || rawHosts.isEmpty()) {
			return List.of();
		}
		LinkedHashSet<String> normalized = new LinkedHashSet<>();
		for (String raw : rawHosts) {
			if (raw == null || raw.isBlank()) {
				continue;
			}
			if (containsControlChars(raw)) {
				throw new IllegalArgumentException("Allowed host must not contain control characters");
			}
			String candidate = raw.trim().toLowerCase(Locale.ROOT);
			if (candidate.contains("://") || candidate.contains("/") || candidate.contains("\\")
					|| candidate.contains(":") || candidate.contains("@") || candidate.contains("?")
					|| candidate.contains("#") || containsWhitespace(candidate)) {
				throw new IllegalArgumentException(
						"Invalid allowed host '" + candidate + "': specify bare hostnames or *.domain.tld without scheme, port, or path");
			}
			if (candidate.length() > MAX_HOST_LENGTH) {
				throw new IllegalArgumentException("Allowed host exceeds maximum length of " + MAX_HOST_LENGTH + " characters");
			}
			if ("*".equals(candidate) || (!HOSTNAME_PATTERN.matcher(candidate).matches()
					&& !WILDCARD_HOST_PATTERN.matcher(candidate).matches())) {
				throw new IllegalArgumentException(
						"Invalid allowed host '" + candidate + "': must be a valid hostname or single leading wildcard (*.domain.tld)");
			}
			normalized.add(candidate);
			if (normalized.size() > MAX_ALLOWED_HOSTS) {
				throw new IllegalArgumentException("Allowed hosts list cannot exceed " + MAX_ALLOWED_HOSTS + " entries");
			}
		}
		return List.copyOf(normalized);
	}

	public Optional<String> buildValidatedReturnUrl(
			RealmForwardAuth config,
			@Nullable String forwardedProto,
			@Nullable String forwardedHost,
			@Nullable String forwardedUri
	) {
		if (config == null || !config.enabled() || config.allowedHosts().isEmpty()) {
			return Optional.empty();
		}
		String proto = normalizeProto(forwardedProto);
		if (proto == null) {
			return Optional.empty();
		}
		ValidatedHostPort hostPort = parseAndMatchHost(config, forwardedHost);
		if (hostPort == null) {
			return Optional.empty();
		}
		String safeUri = normalizeForwardedUri(forwardedUri);
		if (safeUri == null) {
			return Optional.empty();
		}
		String url = proto + "://" + hostPort.toAuthority(proto) + safeUri;
		if (url.length() > MAX_RETURN_URL_LENGTH) {
			return Optional.empty();
		}
		return Optional.of(url);
	}

	public @Nullable String validateReturnUrlForRealm(UUID realmId, @Nullable String rawReturnUrl) {
		if (realmId == null || rawReturnUrl == null || rawReturnUrl.isBlank()) {
			return null;
		}
		if (rawReturnUrl.length() > MAX_RETURN_URL_LENGTH || containsControlChars(rawReturnUrl)
				|| containsWhitespace(rawReturnUrl) || rawReturnUrl.contains("\\")) {
			return null;
		}
		RealmForwardAuth config = getOrDefaults(realmId);
		if (!config.enabled() || config.allowedHosts().isEmpty()) {
			return null;
		}
		URI uri;
		try {
			uri = URI.create(rawReturnUrl);
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
		String scheme = uri.getScheme();
		if (scheme == null || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
			return null;
		}
		if (uri.getRawUserInfo() != null || uri.getRawFragment() != null) {
			return null;
		}
		String host = uri.getHost();
		if (host == null || !isHostAllowed(config, host)) {
			return null;
		}
		int port = uri.getPort();
		if (port < -1 || port == 0 || port > 65535) {
			return null;
		}
		String rawPath = uri.getRawPath();
		String pathAndQuery = (rawPath == null || rawPath.isEmpty()) ? "/" : rawPath;
		if (!pathAndQuery.startsWith("/") || pathAndQuery.startsWith("//")) {
			return null;
		}
		if (uri.getRawQuery() != null) {
			pathAndQuery = pathAndQuery + "?" + uri.getRawQuery();
		}
		String normalizedScheme = scheme.toLowerCase(Locale.ROOT);
		ValidatedHostPort hostPort = new ValidatedHostPort(host.toLowerCase(Locale.ROOT), port > 0 ? port : null);
		return normalizedScheme + "://" + hostPort.toAuthority(normalizedScheme) + pathAndQuery;
	}

	public static boolean isHostAllowed(RealmForwardAuth config, @Nullable String rawHost) {
		return parseAndMatchHost(config, rawHost) != null;
	}

	public static String sanitizeHeaderValue(@Nullable String value) {
		if (value == null || value.isEmpty()) {
			return "";
		}
		StringBuilder sb = new StringBuilder(value.length());
		for (int i = 0; i < value.length(); i++) {
			char ch = value.charAt(i);
			if (ch != '\r' && ch != '\n' && ch >= 0x20 && ch != 0x7F) {
				sb.append(ch);
			}
		}
		return sb.toString();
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

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static void requireRealmId(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
	}

	private static @Nullable String normalizeProto(@Nullable String rawProto) {
		if (rawProto == null || rawProto.isBlank()) {
			return "https";
		}
		if (containsControlChars(rawProto) || containsWhitespace(rawProto)) {
			return null;
		}
		String normalized = rawProto.trim().toLowerCase(Locale.ROOT);
		if ("http".equals(normalized) || "https".equals(normalized)) {
			return normalized;
		}
		return null;
	}

	private static @Nullable ValidatedHostPort parseAndMatchHost(RealmForwardAuth config, @Nullable String rawHost) {
		if (rawHost == null || rawHost.isBlank() || containsControlChars(rawHost) || containsWhitespace(rawHost)) {
			return null;
		}
		String trimmed = rawHost.trim().toLowerCase(Locale.ROOT);
		if (trimmed.contains(",") || trimmed.contains("/") || trimmed.contains("\\")
				|| trimmed.contains("@") || trimmed.contains("?") || trimmed.contains("#")) {
			return null;
		}
		String hostname = trimmed;
		Integer port = null;
		int colonIdx = trimmed.indexOf(':');
		if (colonIdx >= 0) {
			if (trimmed.indexOf(':', colonIdx + 1) >= 0) {
				return null;
			}
			hostname = trimmed.substring(0, colonIdx);
			String portPart = trimmed.substring(colonIdx + 1);
			if (portPart.isEmpty() || !portPart.chars().allMatch(Character::isDigit)) {
				return null;
			}
			try {
				int parsedPort = Integer.parseInt(portPart);
				if (parsedPort < 1 || parsedPort > 65535) {
					return null;
				}
				port = parsedPort;
			}
			catch (NumberFormatException ex) {
				return null;
			}
		}
		if (hostname.isEmpty() || hostname.length() > MAX_HOST_LENGTH || !HOSTNAME_PATTERN.matcher(hostname).matches()) {
			return null;
		}
		for (String allowed : config.allowedHosts()) {
			if (matchesPattern(hostname, allowed)) {
				return new ValidatedHostPort(hostname, port);
			}
		}
		return null;
	}

	private static boolean matchesPattern(String hostname, String pattern) {
		if (pattern.startsWith("*.")) {
			String suffix = pattern.substring(1); // includes leading '.'
			return hostname.length() > suffix.length() && hostname.endsWith(suffix);
		}
		return hostname.equals(pattern);
	}

	private static @Nullable String normalizeForwardedUri(@Nullable String rawUri) {
		if (rawUri == null || rawUri.isEmpty()) {
			return "/";
		}
		if (rawUri.length() > MAX_RETURN_URL_LENGTH || containsControlChars(rawUri)
				|| containsWhitespace(rawUri) || rawUri.contains("\\")) {
			return null;
		}
		if (!rawUri.startsWith("/") || rawUri.startsWith("//")) {
			return null;
		}
		try {
			URI parsed = URI.create(rawUri);
			if (parsed.getScheme() != null || parsed.getRawAuthority() != null) {
				return null;
			}
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
		return rawUri;
	}

	private static boolean containsControlChars(String value) {
		for (int i = 0; i < value.length(); i++) {
			char ch = value.charAt(i);
			if (ch < 0x20 || ch == 0x7F) {
				return true;
			}
		}
		return false;
	}

	private static boolean containsWhitespace(String value) {
		for (int i = 0; i < value.length(); i++) {
			if (Character.isWhitespace(value.charAt(i))) {
				return true;
			}
		}
		return false;
	}

	private record ValidatedHostPort(String hostname, @Nullable Integer port) {

		private String toAuthority(String proto) {
			if (this.port == null) {
				return this.hostname;
			}
			if (("http".equals(proto) && this.port == 80) || ("https".equals(proto) && this.port == 443)) {
				return this.hostname;
			}
			return this.hostname + ":" + this.port;
		}

	}

}
