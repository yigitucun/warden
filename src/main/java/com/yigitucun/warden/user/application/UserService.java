package com.yigitucun.warden.user.application;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.user.infrastructure.UserQueryRepository;
import com.yigitucun.warden.user.infrastructure.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class UserService {

	public static final int DEFAULT_PAGE_SIZE = 25;
	private static final int MAX_PAGE_SIZE = 100;
	private static final int MAX_USERNAME_LENGTH = 64;
	private static final int MAX_SCIM_USERNAME_LENGTH = 255;
	private static final int MAX_SCIM_EXTERNAL_ID_LENGTH = 255;
	private static final int MAX_EMAIL_LENGTH = 254;
	private static final Pattern USERNAME_PATTERN = Pattern.compile("^[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?$");
	private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^\\s@]+@[^\\s@.]+(?:\\.[^\\s@.]+)+$");

	private final UserRepository userRepository;
	private final UserQueryRepository userQueryRepository;
	private final CacheInvalidationService cacheInvalidationService;
	private final Clock clock;

	@Autowired
	public UserService(
			UserRepository userRepository,
			UserQueryRepository userQueryRepository,
			CacheInvalidationService cacheInvalidationService
	) {
		this(userRepository, userQueryRepository, cacheInvalidationService, Clock.systemUTC());
	}

	UserService(UserRepository userRepository, Clock clock) {
		this(userRepository, null, CacheInvalidationService.noop(), clock);
	}

	UserService(UserRepository userRepository, UserQueryRepository userQueryRepository, Clock clock) {
		this(userRepository, userQueryRepository, CacheInvalidationService.noop(), clock);
	}

	UserService(
			UserRepository userRepository,
			UserQueryRepository userQueryRepository,
			CacheInvalidationService cacheInvalidationService,
			Clock clock
	) {
		this.userRepository = userRepository;
		this.userQueryRepository = userQueryRepository;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.clock = clock;
	}

	@Transactional
	public User create(UUID realmId, String username, String email, String firstName, String lastName) {
		requireRealmId(realmId);
		String normalizedUsername = normalizeUsername(username);
		String normalizedEmail = normalizeEmail(email);
		String normalizedFirstName = normalizeOptionalText(firstName);
		String normalizedLastName = normalizeOptionalText(lastName);

		if (userRepository.existsByRealmIdAndUsername(realmId, normalizedUsername)) {
			throw new UserAlreadyExistsException("User already exists with username: " + normalizedUsername);
		}
		if (normalizedEmail != null && userRepository.existsByRealmIdAndEmail(realmId, normalizedEmail)) {
			throw new UserAlreadyExistsException("User already exists with email: " + normalizedEmail);
		}

		try {
			return userRepository.save(User.create(
					realmId,
					normalizedUsername,
					normalizedEmail,
					normalizedFirstName,
					normalizedLastName,
					now()
			));
		}
		catch (DuplicateKeyException ex) {
			throw new UserAlreadyExistsException("User already exists in realm", ex);
		}
	}

	@Transactional
	public User createScimUser(
			UUID realmId,
			String username,
			String email,
			String firstName,
			String lastName,
			String scimExternalId,
			boolean enabled
	) {
		requireRealmId(realmId);
		String normalizedUsername = normalizeScimUsername(username);
		String normalizedEmail = normalizeEmail(email);
		String normalizedFirstName = normalizeOptionalText(firstName);
		String normalizedLastName = normalizeOptionalText(lastName);
		String normalizedExternalId = normalizeScimExternalId(scimExternalId);

		if (existsByUsernameIgnoreCase(realmId, normalizedUsername, null)) {
			throw new UserAlreadyExistsException("User already exists with userName: " + normalizedUsername);
		}
		if (normalizedEmail != null && userRepository.existsByRealmIdAndEmail(realmId, normalizedEmail)) {
			throw new UserAlreadyExistsException("User already exists with email: " + normalizedEmail);
		}
		if (normalizedExternalId != null && existsByScimExternalId(realmId, normalizedExternalId, null)) {
			throw new UserAlreadyExistsException("User already exists with externalId: " + normalizedExternalId);
		}

		try {
			return userRepository.save(User.createForScim(
					realmId,
					normalizedUsername,
					normalizedEmail,
					normalizedFirstName,
					normalizedLastName,
					normalizedExternalId,
					enabled,
					now()
			));
		}
		catch (DuplicateKeyException ex) {
			throw new UserAlreadyExistsException("User already exists in realm", ex);
		}
	}

	@Transactional
	public User updateScimUser(
			UUID realmId,
			UUID userId,
			String username,
			String email,
			String firstName,
			String lastName,
			String scimExternalId
	) {
		requireRealmId(realmId);
		requireUserId(userId);
		String normalizedUsername = normalizeScimUsername(username);
		String normalizedEmail = normalizeEmail(email);
		String normalizedFirstName = normalizeOptionalText(firstName);
		String normalizedLastName = normalizeOptionalText(lastName);
		String normalizedExternalId = normalizeScimExternalId(scimExternalId);

		User existing = getById(realmId, userId);
		boolean usernameChanged = !existing.username().equalsIgnoreCase(normalizedUsername)
				|| !existing.username().equals(normalizedUsername);
		if (usernameChanged && existsByUsernameIgnoreCase(realmId, normalizedUsername, existing.id())) {
			throw new UserAlreadyExistsException("User already exists with userName: " + normalizedUsername);
		}
		boolean emailChanged = !Objects.equals(existing.email(), normalizedEmail);
		if (emailChanged && normalizedEmail != null && userRepository.existsByRealmIdAndEmail(realmId, normalizedEmail)) {
			throw new UserAlreadyExistsException("User already exists with email: " + normalizedEmail);
		}
		boolean externalIdChanged = !Objects.equals(existing.scimExternalId(), normalizedExternalId);
		if (externalIdChanged && normalizedExternalId != null
				&& existsByScimExternalId(realmId, normalizedExternalId, existing.id())) {
			throw new UserAlreadyExistsException("User already exists with externalId: " + normalizedExternalId);
		}

		boolean emailVerified = !emailChanged && existing.emailVerified();
		try {
			User saved = userRepository.save(existing.withScimAttributes(
					normalizedUsername,
					normalizedEmail,
					normalizedFirstName,
					normalizedLastName,
					normalizedExternalId,
					emailVerified,
					now()
			));
			evictForwardAuthUser(realmId, saved.id());
			return saved;
		}
		catch (DuplicateKeyException ex) {
			throw new UserAlreadyExistsException("User already exists in realm", ex);
		}
	}

	public Optional<User> findByScimExternalId(UUID realmId, String scimExternalId) {
		requireRealmId(realmId);
		if (scimExternalId == null || scimExternalId.isBlank()) {
			return Optional.empty();
		}
		return userRepository.findByRealmIdAndScimExternalId(realmId, scimExternalId.trim());
	}

	@Transactional
	public User updateProfile(UUID realmId, UUID userId, String email, String firstName, String lastName) {
		requireRealmId(realmId);
		requireUserId(userId);
		String normalizedEmail = normalizeEmail(email);
		String normalizedFirstName = normalizeOptionalText(firstName);
		String normalizedLastName = normalizeOptionalText(lastName);

		User existing = getById(realmId, userId);
		boolean emailChanged = !Objects.equals(existing.email(), normalizedEmail);
		if (emailChanged && normalizedEmail != null && userRepository.existsByRealmIdAndEmail(realmId, normalizedEmail)) {
			throw new UserAlreadyExistsException("User already exists with email: " + normalizedEmail);
		}

		boolean emailVerified = !emailChanged && existing.emailVerified();
		try {
			User saved = userRepository.save(existing.withProfile(
					normalizedEmail,
					normalizedFirstName,
					normalizedLastName,
					emailVerified,
					now()
			));
			evictForwardAuthUser(realmId, saved.id());
			return saved;
		}
		catch (DuplicateKeyException ex) {
			throw new UserAlreadyExistsException("User already exists with email: " + normalizedEmail, ex);
		}
	}

	@Transactional
	public UserMetadataUpdateResult updateMetadata(
			UUID realmId,
			UUID userId,
			String publicMetadataJson,
			String privateMetadataJson
	) {
		requireRealmId(realmId);
		requireUserId(userId);
		User existing = getById(realmId, userId);
		String nextPublic = publicMetadataJson != null
				? UserMetadataValidator.validateAndNormalize(publicMetadataJson, "public_metadata")
				: existing.publicMetadata();
		String nextPrivate = privateMetadataJson != null
				? UserMetadataValidator.validateAndNormalize(privateMetadataJson, "private_metadata")
				: existing.privateMetadata();
		List<String> changedPublicKeys = UserMetadataValidator.diffTopLevelKeys(existing.publicMetadata(), nextPublic);
		List<String> changedPrivateKeys = UserMetadataValidator.diffTopLevelKeys(existing.privateMetadata(), nextPrivate);
		if (changedPublicKeys.isEmpty() && changedPrivateKeys.isEmpty()) {
			return new UserMetadataUpdateResult(existing, List.of(), List.of());
		}
		Instant timestamp = now();
		if (this.userQueryRepository != null) {
			int updated = this.userQueryRepository.updateMetadata(realmId, existing.id(), nextPublic, nextPrivate, timestamp);
			if (updated == 0) {
				throw new UserNotFoundException("User not found: " + userId);
			}
		}
		User saved = existing.withMetadata(nextPublic, nextPrivate, timestamp);
		evictForwardAuthUser(realmId, saved.id());
		return new UserMetadataUpdateResult(saved, changedPublicKeys, changedPrivateKeys);
	}

	@Transactional
	public User setEnabled(UUID realmId, UUID userId, boolean enabled) {
		requireRealmId(realmId);
		requireUserId(userId);
		User existing = getById(realmId, userId);
		if (existing.enabled() == enabled) {
			return existing;
		}
		User saved = userRepository.save(existing.withEnabled(enabled, now()));
		evictForwardAuthUser(realmId, saved.id());
		return saved;
	}

	@Transactional
	public User setEmailVerified(UUID realmId, UUID userId, boolean emailVerified) {
		requireRealmId(realmId);
		requireUserId(userId);
		User existing = getById(realmId, userId);
		if (existing.emailVerified() == emailVerified && (emailVerified || !existing.emailMfaEnabled())) {
			return existing;
		}
		return userRepository.save(existing.withEmailVerified(emailVerified, now()));
	}

	@Transactional
	public User setEmailMfaEnabled(UUID realmId, UUID userId, boolean emailMfaEnabled) {
		requireRealmId(realmId);
		requireUserId(userId);
		User existing = getById(realmId, userId);
		if (emailMfaEnabled) {
			if (existing.email() == null || existing.email().isBlank() || !existing.emailVerified()) {
				throw new IllegalStateException("Verified email address is required for Email MFA");
			}
		}
		if (existing.emailMfaEnabled() == emailMfaEnabled) {
			return existing;
		}
		return userRepository.save(existing.withEmailMfaEnabled(emailMfaEnabled, now()));
	}

	@Transactional
	public User recordFailedLogin(UUID realmId, UUID userId, int maxLoginFailures, int lockoutDurationSeconds) {
		return recordFailedLogin(realmId, userId, maxLoginFailures, lockoutDurationSeconds, lockoutDurationSeconds);
	}

	@Transactional
	public User recordFailedLogin(
			UUID realmId,
			UUID userId,
			int maxLoginFailures,
			int failureWindowSeconds,
			int lockoutDurationSeconds
	) {
		requireRealmId(realmId);
		requireUserId(userId);
		if (maxLoginFailures < 1) {
			throw new IllegalArgumentException("Max login failures must be at least 1");
		}
		if (failureWindowSeconds < 1) {
			throw new IllegalArgumentException("Failure window must be positive");
		}
		if (lockoutDurationSeconds < 1) {
			throw new IllegalArgumentException("Lockout duration must be positive");
		}
		Instant now = now();
		if (this.userQueryRepository != null) {
			Instant windowCutoff = now.minusSeconds(failureWindowSeconds);
			Instant lockoutUntil = now.plusSeconds(lockoutDurationSeconds);
			return this.userQueryRepository.recordFailedLogin(
							realmId, userId, maxLoginFailures, windowCutoff, lockoutUntil, now)
					.orElseThrow(() -> new UserNotFoundException("User not found: " + userId));
		}
		User existing = getById(realmId, userId);
		boolean lockoutExpired = existing.lockedUntil() != null && !existing.lockedUntil().isAfter(now);
		boolean windowExpired = existing.lastFailedLoginAt() != null
				&& existing.lastFailedLoginAt().plusSeconds(failureWindowSeconds).isBefore(now);
		int baseAttempts = (lockoutExpired || windowExpired) ? 0 : existing.failedLoginAttempts();
		int nextAttempts = baseAttempts + 1;
		Instant lockedUntil = nextAttempts >= maxLoginFailures
				? now.plusSeconds(lockoutDurationSeconds)
				: null;
		return userRepository.save(existing.withLoginFailure(nextAttempts, lockedUntil, now, now));
	}

	@Transactional
	public void resetFailedLoginAttempts(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireUserId(userId);
		if (this.userQueryRepository != null) {
			this.userQueryRepository.resetFailedLoginAttempts(realmId, userId, now());
			return;
		}
		User existing = getById(realmId, userId);
		if (existing.failedLoginAttempts() == 0 && existing.lockedUntil() == null && existing.lastFailedLoginAt() == null) {
			return;
		}
		userRepository.save(existing.withLoginReset(now()));
	}

	@Transactional
	public User unlock(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireUserId(userId);
		User existing = getById(realmId, userId);
		if (existing.failedLoginAttempts() == 0 && existing.lockedUntil() == null && existing.lastFailedLoginAt() == null) {
			return existing;
		}
		return userRepository.save(existing.withLoginReset(now()));
	}

	@Transactional
	public void delete(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireUserId(userId);
		User existing = getById(realmId, userId);
		userRepository.deleteByRealmIdAndId(realmId, existing.id());
		evictForwardAuthUser(realmId, existing.id());
	}

	public Optional<User> findById(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		if (userId == null) {
			return Optional.empty();
		}
		return userRepository.findByRealmIdAndId(realmId, userId);
	}

	public User getById(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireUserId(userId);
		return userRepository.findByRealmIdAndId(realmId, userId)
				.orElseThrow(() -> new UserNotFoundException("User not found: " + userId));
	}

	public Optional<User> findByUsername(UUID realmId, String username) {
		requireRealmId(realmId);
		String normalized = UserIdentifierNormalizer.normalizeUsername(username);
		if (normalized == null) {
			return Optional.empty();
		}
		return userRepository.findByRealmIdAndUsername(realmId, normalized);
	}

	public Optional<User> findByEmail(UUID realmId, String email) {
		requireRealmId(realmId);
		String normalized = UserIdentifierNormalizer.normalizeEmail(email);
		if (normalized == null) {
			return Optional.empty();
		}
		return userRepository.findByRealmIdAndEmail(realmId, normalized);
	}

	public List<User> findAllByRealm(UUID realmId) {
		requireRealmId(realmId);
		return userRepository.findAllByRealmIdOrderByUsernameAsc(realmId);
	}

	public UserPage findPageByRealm(UUID realmId, String searchQuery, int page, int pageSize) {
		requireRealmId(realmId);
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();

		long totalItems = this.userQueryRepository.countByRealm(realmId, normalizedQuery);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
		List<User> items = totalItems == 0
				? List.of()
				: this.userQueryRepository.findByRealm(realmId, normalizedQuery, safeSize, effectivePage * safeSize);

		return new UserPage(items, effectivePage, safeSize, totalItems, totalPages);
	}

	public long countByRealm(UUID realmId) {
		requireRealmId(realmId);
		return this.userQueryRepository.countByRealm(realmId, null);
	}

	public List<User> findByIds(UUID realmId, Collection<UUID> userIds) {
		requireRealmId(realmId);
		if (userIds == null || userIds.isEmpty()) {
			return List.of();
		}
		return this.userQueryRepository.findByRealmIdAndIdIn(realmId, userIds);
	}

	public List<User> findByUsernamesOrEmails(
			UUID realmId,
			Collection<String> usernames,
			Collection<String> emails
	) {
		requireRealmId(realmId);
		return this.userQueryRepository.findByRealmIdAndUsernamesOrEmails(realmId, usernames, emails);
	}

	public List<String> findExistingUsernames(UUID realmId, Collection<String> candidates) {
		requireRealmId(realmId);
		if (candidates == null || candidates.isEmpty()) {
			return List.of();
		}
		if (this.userQueryRepository != null) {
			return this.userQueryRepository.findExistingUsernames(realmId, candidates);
		}
		return candidates.stream()
				.filter(candidate -> candidate != null && !candidate.isBlank())
				.map(String::trim)
				.distinct()
				.filter(candidate -> this.userRepository.existsByRealmIdAndUsername(realmId, candidate))
				.toList();
	}

	public List<String> findUsernamesByBaseOrDashPrefix(UUID realmId, String baseUsername) {
		requireRealmId(realmId);
		if (baseUsername == null || baseUsername.isBlank()) {
			return List.of();
		}
		if (this.userQueryRepository != null) {
			return this.userQueryRepository.findUsernamesByBaseOrDashPrefix(realmId, baseUsername.trim());
		}
		return this.userRepository.findByRealmIdAndUsername(realmId, baseUsername.trim())
				.map(user -> List.of(user.username()))
				.orElse(List.of());
	}

	private void evictForwardAuthUser(UUID realmId, UUID userId) {
		this.cacheInvalidationService.publishAndInvalidateLocal(
				CacheInvalidationService.CACHE_FORWARD_AUTH_USER,
				realmId + "/" + userId
		);
	}

	private Instant now() {
		return Instant.now(clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static void requireRealmId(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
	}

	private static void requireUserId(UUID userId) {
		if (userId == null) {
			throw new IllegalArgumentException("User ID must not be null");
		}
	}

	private boolean existsByUsernameIgnoreCase(UUID realmId, String username, UUID excludeUserId) {
		if (this.userQueryRepository != null) {
			return this.userQueryRepository.existsByRealmIdAndUsernameIgnoreCase(realmId, username, excludeUserId);
		}
		return this.userRepository.existsByRealmIdAndUsername(realmId, username);
	}

	private boolean existsByScimExternalId(UUID realmId, String scimExternalId, UUID excludeUserId) {
		if (this.userQueryRepository != null) {
			return this.userQueryRepository.existsByRealmIdAndScimExternalId(realmId, scimExternalId, excludeUserId);
		}
		return this.userRepository.existsByRealmIdAndScimExternalId(realmId, scimExternalId);
	}

	private static String normalizeScimUsername(String username) {
		String trimmed = UserIdentifierNormalizer.normalizeUsername(username);
		if (trimmed == null) {
			throw new IllegalArgumentException("userName must not be blank");
		}
		if (trimmed.length() > MAX_SCIM_USERNAME_LENGTH) {
			throw new IllegalArgumentException("userName must not exceed " + MAX_SCIM_USERNAME_LENGTH + " characters");
		}
		for (int i = 0; i < trimmed.length(); i++) {
			char c = trimmed.charAt(i);
			if (Character.isWhitespace(c) || c < 0x20 || c == 0x7F) {
				throw new IllegalArgumentException("userName must not contain whitespace or control characters");
			}
		}
		return trimmed;
	}

	private static String normalizeScimExternalId(String externalId) {
		if (externalId == null || externalId.isBlank()) {
			return null;
		}
		String trimmed = externalId.trim();
		if (trimmed.length() > MAX_SCIM_EXTERNAL_ID_LENGTH) {
			throw new IllegalArgumentException(
					"externalId must not exceed " + MAX_SCIM_EXTERNAL_ID_LENGTH + " characters");
		}
		for (int i = 0; i < trimmed.length(); i++) {
			char c = trimmed.charAt(i);
			if (c < 0x20 || c == 0x7F) {
				throw new IllegalArgumentException("externalId must not contain control characters");
			}
		}
		return trimmed;
	}

	private static String normalizeUsername(String username) {
		String trimmed = UserIdentifierNormalizer.normalizeUsername(username);
		if (trimmed == null) {
			throw new IllegalArgumentException("Username must not be blank");
		}
		if (trimmed.length() > MAX_USERNAME_LENGTH || !USERNAME_PATTERN.matcher(trimmed).matches()) {
			throw new IllegalArgumentException(
					"Username must be 1 to 64 characters and contain only letters, digits, dots, underscores, or hyphens");
		}
		return trimmed;
	}

	private static String normalizeEmail(String email) {
		String normalized = UserIdentifierNormalizer.normalizeEmail(email);
		if (normalized == null) {
			return null;
		}
		if (normalized.length() > MAX_EMAIL_LENGTH || !EMAIL_PATTERN.matcher(normalized).matches()) {
			throw new IllegalArgumentException("Email must be a valid email address");
		}
		return normalized;
	}

	private static String normalizeOptionalText(String value) {
		if (value == null || value.isBlank()) {
			return null;
		}
		return value.trim();
	}

}
