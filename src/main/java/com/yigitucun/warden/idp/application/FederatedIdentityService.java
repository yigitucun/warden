package com.yigitucun.warden.idp.application;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import com.yigitucun.warden.idp.domain.FederatedIdentity;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.infrastructure.FederatedIdentityRepository;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserAlreadyExistsException;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class FederatedIdentityService {

	private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$");
	private static final int MAX_BASE_USERNAME_LENGTH = 52;

	private final FederatedIdentityRepository repository;
	private final UserService userService;
	private final SecureRandom secureRandom;
	private final Clock clock;

	@Autowired
	public FederatedIdentityService(FederatedIdentityRepository repository, UserService userService) {
		this(repository, userService, new SecureRandom(), Clock.systemUTC());
	}

	FederatedIdentityService(
			FederatedIdentityRepository repository,
			UserService userService,
			SecureRandom secureRandom,
			Clock clock
	) {
		this.repository = repository;
		this.userService = userService;
		this.secureRandom = secureRandom;
		this.clock = clock;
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

	@Transactional
	public FederatedIdentity linkIdentity(
			UUID realmId,
			UUID userId,
			UUID providerId,
			String externalUserId,
			String externalEmail
	) {
		if (realmId == null || userId == null || providerId == null) {
			throw new IllegalArgumentException("Realm ID, user ID, and provider ID are required");
		}
		if (externalUserId == null || externalUserId.isBlank()) {
			throw new IllegalArgumentException("External user ID must not be blank");
		}
		this.userService.getById(realmId, userId);
		String normalizedEmail = normalizeOptionalEmail(externalEmail);
		FederatedIdentity link = new FederatedIdentity(
				UUID.randomUUID(),
				realmId,
				userId,
				providerId,
				externalUserId.trim(),
				normalizedEmail,
				now()
		);
		return this.repository.insert(link);
	}

	@Transactional
	public User resolveOrProvisionUser(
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

		String externalUserId = profile.externalUserId().trim();
		Optional<FederatedIdentity> existingLink = this.repository.findByRealmIdAndProviderIdAndExternalUserId(
				realm.id(),
				provider.id(),
				externalUserId
		);
		if (existingLink.isPresent()) {
			return this.userService.findById(realm.id(), existingLink.get().userId())
					.orElseThrow(() -> new FederatedAuthenticationException(
							"linked_user_missing",
							"Federated user account no longer exists"
					));
		}

		if (!provider.autoCreateUsers()) {
			throw new FederatedAuthenticationException(
					"auto_create_disabled",
					"Automatic user creation is disabled for provider " + provider.alias()
			);
		}

		String normalizedEmail = normalizeOptionalEmail(profile.email());
		if (normalizedEmail != null && this.userService.findByEmail(realm.id(), normalizedEmail).isPresent()) {
			throw new FederatedAuthenticationException(
					"email_conflict",
					"A user with this email address already exists in the realm"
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
				now()
		));
		return createdUser;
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

		Set<String> existingUsernames = new HashSet<>(
				this.userService.findUsernamesByBaseOrDashPrefix(realmId, base)
		);
		if (!existingUsernames.contains(base)) {
			return base;
		}
		for (int suffix = 1; suffix <= 25; suffix++) {
			String candidate = base + "-" + suffix;
			if (!existingUsernames.contains(candidate)) {
				return candidate;
			}
		}
		byte[] rand = new byte[4];
		this.secureRandom.nextBytes(rand);
		return base + "-" + HexFormat.of().formatHex(rand);
	}

	static String sanitizeUsername(String raw) {
		if (raw == null) {
			return "";
		}
		String lower = raw.trim().toLowerCase(Locale.ROOT);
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
		if (email == null || email.isBlank()) {
			return null;
		}
		String normalized = email.trim().toLowerCase(Locale.ROOT);
		return EMAIL_PATTERN.matcher(normalized).matches() ? normalized : null;
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

}
