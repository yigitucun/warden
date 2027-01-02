package com.yigitucun.warden.idp.application;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.idp.domain.FederatedIdentity;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.infrastructure.FederatedIdentityRepository;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.realm.domain.AccountLinkingMode;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserAlreadyExistsException;
import com.yigitucun.warden.user.application.UserIdentifierNormalizer;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class FederatedIdentityService {

	private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$");
	private static final int MAX_BASE_USERNAME_LENGTH = 52;

	private final FederatedIdentityRepository repository;
	private final UserService userService;
	private final @Nullable CredentialService credentialService;
	private final @Nullable PasskeyService passkeyService;
	private final SecureRandom secureRandom;
	private final Clock clock;

	@Autowired
	public FederatedIdentityService(
			FederatedIdentityRepository repository,
			UserService userService,
			CredentialService credentialService,
			PasskeyService passkeyService
	) {
		this(repository, userService, credentialService, passkeyService, new SecureRandom(), Clock.systemUTC());
	}

	public FederatedIdentityService(FederatedIdentityRepository repository, UserService userService) {
		this(repository, userService, null, null, new SecureRandom(), Clock.systemUTC());
	}

	FederatedIdentityService(
			FederatedIdentityRepository repository,
			UserService userService,
			SecureRandom secureRandom,
			Clock clock
	) {
		this(repository, userService, null, null, secureRandom, clock);
	}

	FederatedIdentityService(
			FederatedIdentityRepository repository,
			UserService userService,
			@Nullable CredentialService credentialService,
			@Nullable PasskeyService passkeyService,
			SecureRandom secureRandom,
			Clock clock
	) {
		this.repository = repository;
		this.userService = userService;
		this.credentialService = credentialService;
		this.passkeyService = passkeyService;
		this.secureRandom = secureRandom;
		this.clock = clock;
	}

	public Optional<FederatedIdentity> findById(UUID realmId, UUID identityId) {
		if (realmId == null || identityId == null) {
			return Optional.empty();
		}
		return this.repository.findByRealmIdAndId(realmId, identityId);
	}

	public Optional<FederatedIdentity> findByUserAndProvider(UUID realmId, UUID userId, UUID providerId) {
		if (realmId == null || userId == null || providerId == null) {
			return Optional.empty();
		}
		return this.repository.findByRealmIdAndUserIdAndProviderId(realmId, userId, providerId);
	}

	public Optional<FederatedIdentity> findByExternalIdentity(
			UUID realmId,
			UUID providerId,
			String externalUserId
	) {
		if (realmId == null || providerId == null || externalUserId == null || externalUserId.isBlank()) {
			return Optional.empty();
		}
		return this.repository.findByRealmIdAndProviderIdAndExternalUserId(
				realmId,
				providerId,
				externalUserId.trim()
		);
	}

	public List<FederatedIdentity> findAllByUser(UUID realmId, UUID userId) {
		if (realmId == null || userId == null) {
			throw new IllegalArgumentException("Realm ID and user ID are required");
		}
		return this.repository.findAllByRealmIdAndUserId(realmId, userId);
	}

	public boolean hasOtherAuthMethodExcluding(UUID realmId, UUID userId, UUID excludeIdentityId) {
		if (realmId == null || userId == null || excludeIdentityId == null) {
			return false;
		}
		if (this.credentialService != null && this.credentialService.hasPassword(realmId, userId)) {
			return true;
		}
		if (this.passkeyService != null && this.passkeyService.hasPasskeys(realmId, userId)) {
			return true;
		}
		return this.repository.countOtherEnabledByRealmIdAndUserId(realmId, userId, excludeIdentityId) > 0;
	}

	@Transactional
	public FederatedIdentity linkIdentity(
			UUID realmId,
			UUID userId,
			UUID providerId,
			String externalUserId,
			String externalEmail
	) {
		return linkIdentity(realmId, userId, providerId, externalUserId, externalEmail, null);
	}

	@Transactional
	public FederatedIdentity linkIdentity(
			UUID realmId,
			UUID userId,
			UUID providerId,
			String externalUserId,
			String externalEmail,
			@Nullable String externalUsername
	) {
		if (realmId == null || userId == null || providerId == null) {
			throw new IllegalArgumentException("Realm ID, user ID, and provider ID are required");
		}
		if (externalUserId == null || externalUserId.isBlank()) {
			throw new IllegalArgumentException("External user ID must not be blank");
		}
		this.userService.getById(realmId, userId);
		Instant timestamp = now();
		String normalizedEmail = normalizeOptionalEmail(externalEmail);
		String normalizedUsername = normalizeOptionalUsername(externalUsername);
		FederatedIdentity link = new FederatedIdentity(
				UUID.randomUUID(),
				realmId,
				userId,
				providerId,
				externalUserId.trim(),
				normalizedEmail,
				normalizedUsername,
				timestamp,
				timestamp
		);
		try {
			return this.repository.insert(link);
		}
		catch (DuplicateKeyException ex) {
			throw new FederatedIdentityConflictException(
					"identity_conflict",
					"Federated identity or provider link already exists",
					ex
			);
		}
	}

	/**
	 * Links an external identity to an already-authenticated Warden user.
	 * Enforces strict anti-takeover guards: never steals an identity already linked to another user,
	 * and allows at most one linked external identity per (realm, user, provider).
	 */
	@Transactional
	public FederatedIdentity linkAuthenticatedUserIdentity(
			Realm realm,
			IdentityProvider provider,
			UUID userId,
			ExternalUserProfile profile
	) {
		if (realm == null || provider == null || !realm.id().equals(provider.realmId())) {
			throw new FederatedIdentityConflictException("invalid_realm", "Realm and identity provider mismatch");
		}
		if (!provider.enabled()) {
			throw new FederatedIdentityConflictException("provider_disabled", "Identity provider is disabled");
		}
		if (userId == null) {
			throw new IllegalArgumentException("User ID is required");
		}
		if (profile == null || profile.externalUserId() == null || profile.externalUserId().isBlank()) {
			throw new FederatedAuthenticationException("missing_external_id", "External user identifier is missing");
		}

		this.repository.lockUserForUpdate(realm.id(), userId);
		this.userService.getById(realm.id(), userId);

		String externalUserId = profile.externalUserId().trim();
		Optional<FederatedIdentity> existingExternal = this.repository.findByRealmIdAndProviderIdAndExternalUserId(
				realm.id(),
				provider.id(),
				externalUserId
		);
		if (existingExternal.isPresent()) {
			if (!existingExternal.get().userId().equals(userId)) {
				throw new FederatedIdentityConflictException(
						"already_linked_other_user",
						"This external account is already linked to another user in this realm"
				);
			}
			throw new FederatedIdentityConflictException(
					"already_linked_provider",
					"This identity provider is already linked to your account"
			);
		}

		Optional<FederatedIdentity> existingForProvider = this.repository.findByRealmIdAndUserIdAndProviderId(
				realm.id(),
				userId,
				provider.id()
		);
		if (existingForProvider.isPresent()) {
			throw new FederatedIdentityConflictException(
					"already_linked_provider",
					"This identity provider is already linked to your account"
			);
		}

		Instant timestamp = now();
		FederatedIdentity link = new FederatedIdentity(
				UUID.randomUUID(),
				realm.id(),
				userId,
				provider.id(),
				externalUserId,
				normalizeOptionalEmail(profile.email()),
				normalizeOptionalUsername(profile.preferredUsername()),
				timestamp,
				timestamp
		);
		try {
			return this.repository.insert(link);
		}
		catch (DuplicateKeyException ex) {
			throw new FederatedIdentityConflictException(
					"already_linked_other_user",
					"This external account could not be linked due to a conflicting identity link",
					ex
			);
		}
	}

	/**
	 * Removes a linked federated identity on behalf of the authenticated user.
	 * Atomically checks (with a row lock on {@code users}) that the user retains at least one
	 * other viable sign-in method (local password, passkey, or another enabled federated identity).
	 */
	@Transactional
	public FederatedIdentity unlinkIdentitySelfService(UUID realmId, UUID userId, UUID identityId) {
		if (realmId == null || userId == null || identityId == null) {
			throw new IllegalArgumentException("Realm ID, user ID, and identity ID are required");
		}
		this.repository.lockUserForUpdate(realmId, userId);
		FederatedIdentity existing = this.repository.findByRealmIdAndUserIdAndId(realmId, userId, identityId)
				.orElseThrow(() -> new FederatedIdentityNotFoundException("Linked identity not found: " + identityId));
		if (!hasOtherAuthMethodExcluding(realmId, userId, existing.id())) {
			throw new LastAuthMethodException(
					"Cannot unlink your last remaining sign-in method. Set a password, register a passkey, or link another provider first."
			);
		}
		this.repository.deleteByRealmIdAndUserIdAndId(realmId, userId, existing.id());
		return existing;
	}

	/**
	 * Removes a linked federated identity via an authorized administrator action.
	 * Permitted even if it is the user's sole sign-in method (e.g., incident response),
	 * returning whether the user retains another sign-in method for audit visibility.
	 */
	@Transactional
	public AdminUnlinkResult unlinkIdentityByAdmin(UUID realmId, UUID userId, UUID identityId) {
		if (realmId == null || userId == null || identityId == null) {
			throw new IllegalArgumentException("Realm ID, user ID, and identity ID are required");
		}
		this.repository.lockUserForUpdate(realmId, userId);
		FederatedIdentity existing = this.repository.findByRealmIdAndUserIdAndId(realmId, userId, identityId)
				.orElseThrow(() -> new FederatedIdentityNotFoundException("Linked identity not found: " + identityId));
		boolean hasRemainingAuthMethod = hasOtherAuthMethodExcluding(realmId, userId, existing.id());
		this.repository.deleteByRealmIdAndUserIdAndId(realmId, userId, existing.id());
		return new AdminUnlinkResult(existing, !hasRemainingAuthMethod);
	}

	@Transactional
	public User resolveOrProvisionUser(
			Realm realm,
			IdentityProvider provider,
			ExternalUserProfile profile
	) {
		return resolveOrProvisionUserWithOutcome(realm, provider, profile).user();
	}

	@Transactional
	public ResolutionResult resolveOrProvisionUserWithOutcome(
			Realm realm,
			IdentityProvider provider,
			ExternalUserProfile profile
	) {
		if (realm == null || provider == null || !realm.id().equals(provider.realmId())) {
			throw new FederatedAuthenticationException("invalid_realm", "Realm and identity provider mismatch");
		}
		if (profile == null || profile.externalUserId() == null || profile.externalUserId().isBlank()) {
			throw new FederatedAuthenticationException("missing_external_id", "External user identifier is missing");
		}

		Instant timestamp = now();
		String externalUserId = profile.externalUserId().trim();
		String normalizedEmail = normalizeOptionalEmail(profile.email());
		String normalizedUsername = normalizeOptionalUsername(profile.preferredUsername());

		Optional<FederatedIdentity> existingLink = this.repository.findByRealmIdAndProviderIdAndExternalUserId(
				realm.id(),
				provider.id(),
				externalUserId
		);
		if (existingLink.isPresent()) {
			FederatedIdentity link = existingLink.get();
			User linkedUser = this.userService.findById(realm.id(), link.userId())
					.orElseThrow(() -> new FederatedAuthenticationException(
							"linked_user_missing",
							"Federated user account no longer exists"
					));
			this.repository.updateUsageMetadata(
					realm.id(),
					link.id(),
					normalizedEmail,
					normalizedUsername,
					timestamp
			);
			return new ResolutionResult(linkedUser, false);
		}

		if (normalizedEmail != null) {
			Optional<User> existingUserOpt = this.userService.findByEmail(realm.id(), normalizedEmail);
			if (existingUserOpt.isPresent()) {
				User existingUser = existingUserOpt.get();
				if (realm.accountLinkingMode() == AccountLinkingMode.VERIFIED_EMAIL_AUTO
						&& profile.emailVerified()
						&& existingUser.emailVerified()) {
					if (this.repository.findByRealmIdAndUserIdAndProviderId(
							realm.id(), existingUser.id(), provider.id()).isPresent()) {
						throw new FederatedAuthenticationException(
								"provider_already_linked",
								"This account is already linked to a different external identity for provider " + provider.alias()
						);
					}
					try {
						this.repository.insert(new FederatedIdentity(
								UUID.randomUUID(),
								realm.id(),
								existingUser.id(),
								provider.id(),
								externalUserId,
								normalizedEmail,
								normalizedUsername,
								timestamp,
								timestamp
						));
					}
					catch (DuplicateKeyException ex) {
						throw new FederatedAuthenticationException(
								"identity_conflict",
								"Conflicting federated identity link",
								ex
						);
					}
					return new ResolutionResult(existingUser, true);
				}
				throw new FederatedAuthenticationException(
						"email_conflict",
						"A user with this email address already exists in the realm"
				);
			}
		}

		if (!provider.autoCreateUsers()) {
			throw new FederatedAuthenticationException(
					"auto_create_disabled",
					"Automatic user creation is disabled for provider " + provider.alias()
			);
		}

		String uniqueUsername = deriveUniqueUsername(realm.id(), provider, profile, normalizedEmail);
		User createdUser;
		try {
			createdUser = this.userService.create(
					realm.id(),
					uniqueUsername,
					normalizedEmail,
					profile.firstName(),
					profile.lastName()
			);
		}
		catch (UserAlreadyExistsException ex) {
			throw new FederatedAuthenticationException("user_conflict", "Conflicting user account in realm", ex);
		}

		if (normalizedEmail != null && profile.emailVerified()) {
			createdUser = this.userService.setEmailVerified(realm.id(), createdUser.id(), true);
		}

		this.repository.insert(new FederatedIdentity(
				UUID.randomUUID(),
				realm.id(),
				createdUser.id(),
				provider.id(),
				externalUserId,
				normalizedEmail,
				normalizedUsername,
				timestamp,
				timestamp
		));
		return new ResolutionResult(createdUser, false, true);
	}

	private String deriveUniqueUsername(
			UUID realmId,
			IdentityProvider provider,
			ExternalUserProfile profile,
			String normalizedEmail
	) {
		String rawCandidate = profile.preferredUsername();
		if (rawCandidate == null || rawCandidate.isBlank()) {
			if (normalizedEmail != null) {
				int atIdx = normalizedEmail.indexOf('@');
				rawCandidate = atIdx > 0 ? normalizedEmail.substring(0, atIdx) : normalizedEmail;
			}
			else {
				rawCandidate = provider.alias() + "-" + profile.externalUserId();
			}
		}

		String base = sanitizeUsername(rawCandidate);
		if (base.isEmpty()) {
			base = provider.alias() + "-user";
		}
		if (base.length() > MAX_BASE_USERNAME_LENGTH) {
			base = sanitizeUsername(base.substring(0, MAX_BASE_USERNAME_LENGTH));
			if (base.isEmpty()) {
				base = provider.alias() + "-user";
			}
		}

		List<String> candidates = new ArrayList<>(26);
		candidates.add(base);
		for (int suffix = 1; suffix <= 25; suffix++) {
			candidates.add(base + "-" + suffix);
		}
		Set<String> existingUsernames = new HashSet<>(
				this.userService.findExistingUsernames(realmId, candidates)
		);
		for (String candidate : candidates) {
			if (!existingUsernames.contains(candidate)) {
				return candidate;
			}
		}
		byte[] rand = new byte[4];
		this.secureRandom.nextBytes(rand);
		return base + "-" + HexFormat.of().formatHex(rand);
	}

	static String sanitizeUsername(String raw) {
		String lower = UserIdentifierNormalizer.normalizeUsernameLowercase(raw);
		if (lower == null) {
			return "";
		}
		StringBuilder sb = new StringBuilder(lower.length());
		for (int i = 0; i < lower.length(); i++) {
			char c = lower.charAt(i);
			if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
				sb.append(c);
			}
			else if (sb.length() > 0 && sb.charAt(sb.length() - 1) != '-') {
				sb.append('-');
			}
		}
		int start = 0;
		while (start < sb.length() && !isAsciiAlphanumeric(sb.charAt(start))) {
			start++;
		}
		int end = sb.length();
		while (end > start && !isAsciiAlphanumeric(sb.charAt(end - 1))) {
			end--;
		}
		return sb.substring(start, end);
	}

	private static boolean isAsciiAlphanumeric(char c) {
		return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
	}

	private static String normalizeOptionalEmail(String email) {
		String normalized = UserIdentifierNormalizer.normalizeEmail(email);
		if (normalized == null) {
			return null;
		}
		return EMAIL_PATTERN.matcher(normalized).matches() ? normalized : null;
	}

	private static String normalizeOptionalUsername(String username) {
		String trimmed = UserIdentifierNormalizer.normalizeUsername(username);
		if (trimmed == null) {
			return null;
		}
		return trimmed.length() > 255 ? trimmed.substring(0, 255) : trimmed;
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	public record ResolutionResult(User user, boolean autoLinked, boolean newlyCreated) {

		public ResolutionResult(User user, boolean autoLinked) {
			this(user, autoLinked, false);
		}

	}

	public record AdminUnlinkResult(FederatedIdentity unlinkedIdentity, boolean removedLastAuthMethod) {
	}

}
