package com.yigitucun.warden.credential.application;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

import com.yigitucun.warden.credential.domain.Credential;
import com.yigitucun.warden.credential.domain.CredentialType;
import com.yigitucun.warden.credential.infrastructure.CredentialRepository;
import com.yigitucun.warden.credential.infrastructure.UserPasswordHistoryRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class CredentialService {

	public static final int MIN_PASSWORD_LENGTH = 8;
	public static final int MAX_PASSWORD_LENGTH = 128;

	private final CredentialRepository credentialRepository;
	private final @Nullable UserPasswordHistoryRepository passwordHistoryRepository;
	private final @Nullable JdbcClient jdbcClient;
	private final UserService userService;
	private final RealmService realmService;
	private final PasswordEncoder passwordEncoder;
	private final Clock clock;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;

	@Autowired
	public CredentialService(
			CredentialRepository credentialRepository,
			UserPasswordHistoryRepository passwordHistoryRepository,
			JdbcClient jdbcClient,
			UserService userService,
			RealmService realmService,
			PasswordEncoder passwordEncoder,
			PlatformTransactionManager transactionManager
	) {
		this(
				credentialRepository,
				passwordHistoryRepository,
				jdbcClient,
				userService,
				realmService,
				passwordEncoder,
				Clock.systemUTC(),
				transactionManager
		);
	}

	public CredentialService(
			CredentialRepository credentialRepository,
			UserPasswordHistoryRepository passwordHistoryRepository,
			UserService userService,
			RealmService realmService,
			PasswordEncoder passwordEncoder,
			PlatformTransactionManager transactionManager
	) {
		this(
				credentialRepository,
				passwordHistoryRepository,
				null,
				userService,
				realmService,
				passwordEncoder,
				Clock.systemUTC(),
				transactionManager
		);
	}

	public CredentialService(
			CredentialRepository credentialRepository,
			UserService userService,
			RealmService realmService,
			PasswordEncoder passwordEncoder
	) {
		this(credentialRepository, null, null, userService, realmService, passwordEncoder, Clock.systemUTC(), null);
	}

	CredentialService(
			CredentialRepository credentialRepository,
			UserService userService,
			RealmService realmService,
			PasswordEncoder passwordEncoder,
			Clock clock
	) {
		this(credentialRepository, null, null, userService, realmService, passwordEncoder, clock, null);
	}

	CredentialService(
			CredentialRepository credentialRepository,
			UserService userService,
			RealmService realmService,
			PasswordEncoder passwordEncoder,
			Clock clock,
			PlatformTransactionManager transactionManager
	) {
		this(credentialRepository, null, null, userService, realmService, passwordEncoder, clock, transactionManager);
	}

	CredentialService(
			CredentialRepository credentialRepository,
			@Nullable UserPasswordHistoryRepository passwordHistoryRepository,
			UserService userService,
			RealmService realmService,
			PasswordEncoder passwordEncoder,
			Clock clock,
			PlatformTransactionManager transactionManager
	) {
		this(credentialRepository, passwordHistoryRepository, null, userService, realmService, passwordEncoder, clock, transactionManager);
	}

	CredentialService(
			CredentialRepository credentialRepository,
			@Nullable UserPasswordHistoryRepository passwordHistoryRepository,
			@Nullable JdbcClient jdbcClient,
			UserService userService,
			RealmService realmService,
			PasswordEncoder passwordEncoder,
			Clock clock,
			PlatformTransactionManager transactionManager
	) {
		this.credentialRepository = credentialRepository;
		this.passwordHistoryRepository = passwordHistoryRepository;
		this.jdbcClient = jdbcClient;
		this.userService = userService;
		this.realmService = realmService;
		this.passwordEncoder = passwordEncoder;
		this.clock = clock;
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
	}

	public Credential setPassword(UUID realmId, UUID userId, String rawPassword) {
		requireRealmId(realmId);
		requireUserId(userId);
		validatePassword(realmId, rawPassword);

		executeRead(() -> userService.getById(realmId, userId));

		String secretHash = passwordEncoder.encode(rawPassword);
		return savePasswordHash(realmId, userId, secretHash);
	}

	public String encodeValidatedPassword(UUID realmId, String rawPassword) {
		validatePassword(realmId, rawPassword);
		return passwordEncoder.encode(rawPassword);
	}

	public Credential setEncodedPassword(UUID realmId, UUID userId, String encodedPasswordHash) {
		requireRealmId(realmId);
		requireUserId(userId);
		if (encodedPasswordHash == null || encodedPasswordHash.isBlank()) {
			throw new IllegalArgumentException("Encoded password hash must not be blank");
		}
		return savePasswordHash(realmId, userId, encodedPasswordHash);
	}

	/**
	 * Stores a pre-validated imported password hash directly (without running Argon2 hashing).
	 * Used by bulk user import to preserve existing user hashes for transparent lazy upgrade.
	 */
	public Credential setImportedPasswordHash(UUID realmId, UUID userId, String validatedPasswordHash) {
		requireRealmId(realmId);
		requireUserId(userId);
		ImportedPasswordHashValidator.validate(validatedPasswordHash);
		return savePasswordHash(realmId, userId, validatedPasswordHash);
	}

	/**
	 * Atomically upgrades a user's stored password hash only when it still matches
	 * {@code expectedCurrentHash}. Returns {@code true} if upgraded, or {@code false} if a
	 * concurrent password reset or upgrade already updated the row.
	 *
	 * <p>Does not record into {@code user_password_history} because the underlying password
	 * did not change.
	 */
	public boolean upgradePasswordHashIfMatches(
			UUID realmId,
			UUID userId,
			String expectedCurrentHash,
			String newNativeHash
	) {
		requireRealmId(realmId);
		requireUserId(userId);
		if (expectedCurrentHash == null || expectedCurrentHash.isBlank()
				|| newNativeHash == null || newNativeHash.isBlank()) {
			return false;
		}
		return executeWrite(() -> {
			if (this.jdbcClient != null) {
				int updated = this.jdbcClient.sql("""
						UPDATE credentials
						SET secret_hash = :newHash, updated_at = :updatedAt
						WHERE realm_id = :realmId
						  AND user_id = :userId
						  AND type = 'PASSWORD'
						  AND secret_hash = :expectedHash
						""")
						.param("newHash", newNativeHash)
						.param("updatedAt", java.sql.Timestamp.from(now()))
						.param("realmId", realmId)
						.param("userId", userId)
						.param("expectedHash", expectedCurrentHash)
						.update();
				return updated > 0;
			}
			Optional<Credential> existingOpt = credentialRepository
					.findByRealmIdAndUserIdAndType(realmId, userId, CredentialType.PASSWORD);
			if (existingOpt.isEmpty()) {
				return false;
			}
			Credential existing = existingOpt.get();
			if (!expectedCurrentHash.equals(existing.secretHash())) {
				return false;
			}
			credentialRepository.save(existing.withSecretHash(newNativeHash, now()));
			return true;
		});
	}

	/**
	 * Rejects {@code rawPassword} if it matches the user's current password or any of the last
	 * {@code realm.passwordHistoryCount()} stored password hashes. Performs Argon2 matching
	 * strictly outside any database transaction so no HikariCP connection is held during hashing.
	 */
	public void assertPasswordNotReused(UUID realmId, UUID userId, String rawPassword) {
		requireRealmId(realmId);
		requireUserId(userId);
		if (this.passwordHistoryRepository == null || rawPassword == null || rawPassword.isEmpty()) {
			return;
		}
		Realm realm = realmService.getById(realmId);
		int historyCount = Math.clamp(realm.passwordHistoryCount(), 0, Realm.MAX_PASSWORD_HISTORY_COUNT);
		if (historyCount <= 0) {
			return;
		}

		record Snapshot(Optional<String> currentHash, List<String> recentHashes) {
		}
		Snapshot snapshot = executeRead(() -> {
			Optional<String> current = credentialRepository
					.findByRealmIdAndUserIdAndType(realmId, userId, CredentialType.PASSWORD)
					.map(Credential::secretHash);
			List<String> recent = this.passwordHistoryRepository.findRecentHashes(realmId, userId, historyCount);
			return new Snapshot(current, recent);
		});

		if (snapshot.currentHash().isPresent()
				&& passwordEncoder.matches(rawPassword, snapshot.currentHash().get())) {
			throw new PasswordReuseException(historyCount);
		}
		for (String previousHash : snapshot.recentHashes()) {
			if (passwordEncoder.matches(rawPassword, previousHash)) {
				throw new PasswordReuseException(historyCount);
			}
		}
	}

	private Credential savePasswordHash(UUID realmId, UUID userId, String secretHash) {
		return executeWrite(() -> {
			userService.getById(realmId, userId);
			Realm realm = realmService.getById(realmId);
			int historyCount = Math.clamp(realm.passwordHistoryCount(), 0, Realm.MAX_PASSWORD_HISTORY_COUNT);
			Instant now = now();
			Optional<Credential> existingOpt = credentialRepository
					.findByRealmIdAndUserIdAndType(realmId, userId, CredentialType.PASSWORD);
			if (existingOpt.isPresent()) {
				Credential existing = existingOpt.get();
				if (this.passwordHistoryRepository != null && historyCount > 0) {
					this.passwordHistoryRepository.insert(realmId, userId, existing.secretHash(), now);
					this.passwordHistoryRepository.pruneToRecent(realmId, userId, historyCount);
				}
				return credentialRepository.save(existing.withSecretHash(secretHash, now));
			}
			return credentialRepository.save(
					Credential.create(realmId, userId, CredentialType.PASSWORD, secretHash, now));
		});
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
		Optional<Credential> loaded = executeRead(
				() -> credentialRepository.findByRealmIdAndUserIdAndType(realmId, userId, CredentialType.PASSWORD));
		return loaded
				.map(credential -> passwordEncoder.matches(rawPassword, credential.secretHash()))
				.orElse(false);
	}

	public boolean hasPassword(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		if (userId == null) {
			return false;
		}
		return executeRead(
				() -> credentialRepository.existsByRealmIdAndUserIdAndType(realmId, userId, CredentialType.PASSWORD));
	}

	public Optional<String> findPasswordHash(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		if (userId == null) {
			return Optional.empty();
		}
		return executeRead(
				() -> credentialRepository.findByRealmIdAndUserIdAndType(realmId, userId, CredentialType.PASSWORD)
						.map(Credential::secretHash));
	}

	public void deletePassword(UUID realmId, UUID userId) {
		deleteByType(realmId, userId, CredentialType.PASSWORD);
	}

	public void deleteByType(UUID realmId, UUID userId, CredentialType type) {
		requireRealmId(realmId);
		requireUserId(userId);
		requireType(type);
		executeWrite(() -> {
			credentialRepository.deleteByRealmIdAndUserIdAndType(realmId, userId, type);
			return null;
		});
	}

	public void deleteAllForUser(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireUserId(userId);
		executeWrite(() -> {
			if (this.passwordHistoryRepository != null) {
				this.passwordHistoryRepository.deleteAllByRealmIdAndUserId(realmId, userId);
			}
			credentialRepository.deleteAllByRealmIdAndUserId(realmId, userId);
			return null;
		});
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
