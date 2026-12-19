package com.yigitucun.warden.credential.application;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.credential.domain.Credential;
import com.yigitucun.warden.credential.domain.CredentialType;
import com.yigitucun.warden.credential.infrastructure.CredentialRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class CredentialService {

	public static final int MIN_PASSWORD_LENGTH = 8;
	public static final int MAX_PASSWORD_LENGTH = 128;

	private final CredentialRepository credentialRepository;
	private final UserService userService;
	private final RealmService realmService;
	private final PasswordEncoder passwordEncoder;
	private final Clock clock;

	@Autowired
	public CredentialService(
			CredentialRepository credentialRepository,
			UserService userService,
			RealmService realmService,
			PasswordEncoder passwordEncoder
	) {
		this(credentialRepository, userService, realmService, passwordEncoder, Clock.systemUTC());
	}

	CredentialService(
			CredentialRepository credentialRepository,
			UserService userService,
			RealmService realmService,
			PasswordEncoder passwordEncoder,
			Clock clock
	) {
		this.credentialRepository = credentialRepository;
		this.userService = userService;
		this.realmService = realmService;
		this.passwordEncoder = passwordEncoder;
		this.clock = clock;
	}

	@Transactional
	public Credential setPassword(UUID realmId, UUID userId, String rawPassword) {
		requireRealmId(realmId);
		requireUserId(userId);
		validatePassword(realmId, rawPassword);

		userService.getById(realmId, userId);

		String secretHash = passwordEncoder.encode(rawPassword);
		Instant now = now();

		return credentialRepository.findByRealmIdAndUserIdAndType(realmId, userId, CredentialType.PASSWORD)
				.map(existing -> credentialRepository.save(existing.withSecretHash(secretHash, now)))
				.orElseGet(() -> credentialRepository.save(
						Credential.create(realmId, userId, CredentialType.PASSWORD, secretHash, now)));
	}

	public void validatePassword(UUID realmId, String rawPassword) {
		requireRealmId(realmId);
		if (rawPassword == null || rawPassword.isBlank()) {
			throw new IllegalArgumentException("Password must not be blank");
		}
		if (rawPassword.length() > MAX_PASSWORD_LENGTH) {
			throw new IllegalArgumentException(
					"Password must not exceed " + MAX_PASSWORD_LENGTH + " characters");
		}
		Realm realm = realmService.getById(realmId);
		validateAgainstPolicy(realm, rawPassword);
	}

	public boolean verifyPassword(UUID realmId, UUID userId, String rawPassword) {
		requireRealmId(realmId);
		if (userId == null || rawPassword == null || rawPassword.isEmpty()) {
			return false;
		}
		return credentialRepository.findByRealmIdAndUserIdAndType(realmId, userId, CredentialType.PASSWORD)
				.map(credential -> passwordEncoder.matches(rawPassword, credential.secretHash()))
				.orElse(false);
	}

	public boolean hasPassword(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		if (userId == null) {
			return false;
		}
		return credentialRepository.existsByRealmIdAndUserIdAndType(realmId, userId, CredentialType.PASSWORD);
	}

	public Optional<String> findPasswordHash(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		if (userId == null) {
			return Optional.empty();
		}
		return credentialRepository.findByRealmIdAndUserIdAndType(realmId, userId, CredentialType.PASSWORD)
				.map(Credential::secretHash);
	}

	@Transactional
	public void deletePassword(UUID realmId, UUID userId) {
		deleteByType(realmId, userId, CredentialType.PASSWORD);
	}

	@Transactional
	public void deleteByType(UUID realmId, UUID userId, CredentialType type) {
		requireRealmId(realmId);
		requireUserId(userId);
		requireType(type);
		credentialRepository.deleteByRealmIdAndUserIdAndType(realmId, userId, type);
	}

	@Transactional
	public void deleteAllForUser(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireUserId(userId);
		credentialRepository.deleteAllByRealmIdAndUserId(realmId, userId);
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

	private static void requireType(CredentialType type) {
		if (type == null) {
			throw new IllegalArgumentException("Credential type must not be null");
		}
	}

	private static void validateAgainstPolicy(Realm realm, String rawPassword) {
		int minLength = Math.max(MIN_PASSWORD_LENGTH, realm.passwordMinLength());
		List<PasswordPolicyViolationException.Violation> violations = new ArrayList<>();
		if (rawPassword.length() < minLength) {
			violations.add(PasswordPolicyViolationException.Violation.TOO_SHORT);
		}
		if (realm.passwordRequireUppercase() && rawPassword.chars().noneMatch(Character::isUpperCase)) {
			violations.add(PasswordPolicyViolationException.Violation.MISSING_UPPERCASE);
		}
		if (realm.passwordRequireLowercase() && rawPassword.chars().noneMatch(Character::isLowerCase)) {
			violations.add(PasswordPolicyViolationException.Violation.MISSING_LOWERCASE);
		}
		if (realm.passwordRequireDigit() && rawPassword.chars().noneMatch(Character::isDigit)) {
			violations.add(PasswordPolicyViolationException.Violation.MISSING_DIGIT);
		}
		if (realm.passwordRequireSpecial() && rawPassword.chars().noneMatch(ch -> !Character.isLetterOrDigit(ch))) {
			violations.add(PasswordPolicyViolationException.Violation.MISSING_SPECIAL);
		}
		if (!violations.isEmpty()) {
			throw new PasswordPolicyViolationException(violations, minLength);
		}
	}

}
