package com.yigitucun.warden.credential.application;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.credential.domain.Credential;
import com.yigitucun.warden.credential.domain.CredentialType;
import com.yigitucun.warden.credential.infrastructure.CredentialRepository;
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
	private final PasswordEncoder passwordEncoder;
	private final Clock clock;

	@Autowired
	public CredentialService(
			CredentialRepository credentialRepository,
			UserService userService,
			PasswordEncoder passwordEncoder
	) {
		this(credentialRepository, userService, passwordEncoder, Clock.systemUTC());
	}

	CredentialService(
			CredentialRepository credentialRepository,
			UserService userService,
			PasswordEncoder passwordEncoder,
			Clock clock
	) {
		this.credentialRepository = credentialRepository;
		this.userService = userService;
		this.passwordEncoder = passwordEncoder;
		this.clock = clock;
	}

	@Transactional
	public Credential setPassword(UUID realmId, UUID userId, String rawPassword) {
		requireRealmId(realmId);
		requireUserId(userId);
		validatePassword(rawPassword);

		userService.getById(realmId, userId);

		String secretHash = passwordEncoder.encode(rawPassword);
		Instant now = now();

		return credentialRepository.findByRealmIdAndUserIdAndType(realmId, userId, CredentialType.PASSWORD)
				.map(existing -> credentialRepository.save(existing.withSecretHash(secretHash, now)))
				.orElseGet(() -> credentialRepository.save(
						Credential.create(realmId, userId, CredentialType.PASSWORD, secretHash, now)));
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

	private static void validatePassword(String rawPassword) {
		if (rawPassword == null || rawPassword.isBlank()) {
			throw new IllegalArgumentException("Password must not be blank");
		}
		if (rawPassword.length() < MIN_PASSWORD_LENGTH || rawPassword.length() > MAX_PASSWORD_LENGTH) {
			throw new IllegalArgumentException(
					"Password must be between " + MIN_PASSWORD_LENGTH + " and " + MAX_PASSWORD_LENGTH + " characters");
		}
	}

}
