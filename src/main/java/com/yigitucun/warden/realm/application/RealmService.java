package com.yigitucun.warden.realm.application;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.infrastructure.RealmRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class RealmService {

	private static final int MAX_SLUG_LENGTH = 64;
	private static final Pattern SLUG_PATTERN = Pattern.compile("^[a-z0-9]+(?:-[a-z0-9]+)*$");

	private final RealmRepository realmRepository;
	private final Clock clock;

	@Autowired
	public RealmService(RealmRepository realmRepository) {
		this(realmRepository, Clock.systemUTC());
	}

	RealmService(RealmRepository realmRepository, Clock clock) {
		this.realmRepository = realmRepository;
		this.clock = clock;
	}

	@Transactional
	public Realm create(String name, String displayName) {
		validateSlug(name);
		String normalizedDisplayName = normalizeDisplayName(displayName);

		if (realmRepository.existsByName(name)) {
			throw new RealmAlreadyExistsException(name);
		}

		try {
			return realmRepository.save(Realm.create(name, normalizedDisplayName, Instant.now(clock)));
		}
		catch (DuplicateKeyException ex) {
			throw new RealmAlreadyExistsException(name);
		}
	}

	@Transactional
	public Realm update(UUID id, String displayName) {
		String normalizedDisplayName = normalizeDisplayName(displayName);
		Realm existing = getById(id);
		return realmRepository.save(existing.withDisplayName(normalizedDisplayName, Instant.now(clock)));
	}

	@Transactional
	public Realm updateSecurityPolicy(
			UUID id,
			int passwordMinLength,
			boolean passwordRequireUppercase,
			boolean passwordRequireLowercase,
			boolean passwordRequireDigit,
			boolean passwordRequireSpecial,
			boolean bruteForceEnabled,
			int maxLoginFailures,
			int lockoutDurationSeconds
	) {
		Realm existing = getById(id);
		return updateSecurityPolicy(
				id,
				passwordMinLength,
				passwordRequireUppercase,
				passwordRequireLowercase,
				passwordRequireDigit,
				passwordRequireSpecial,
				bruteForceEnabled,
				maxLoginFailures,
				lockoutDurationSeconds,
				existing.mfaRequired()
		);
	}

	@Transactional
	public Realm updateSecurityPolicy(
			UUID id,
			int passwordMinLength,
			boolean passwordRequireUppercase,
			boolean passwordRequireLowercase,
			boolean passwordRequireDigit,
			boolean passwordRequireSpecial,
			boolean bruteForceEnabled,
			int maxLoginFailures,
			int lockoutDurationSeconds,
			boolean mfaRequired
	) {
		if (passwordMinLength < Realm.MIN_PASSWORD_MIN_LENGTH || passwordMinLength > Realm.MAX_PASSWORD_MIN_LENGTH) {
			throw new IllegalArgumentException(
					"Password minimum length must be between " + Realm.MIN_PASSWORD_MIN_LENGTH
							+ " and " + Realm.MAX_PASSWORD_MIN_LENGTH);
		}
		if (maxLoginFailures < Realm.MIN_MAX_LOGIN_FAILURES || maxLoginFailures > Realm.MAX_MAX_LOGIN_FAILURES) {
			throw new IllegalArgumentException(
					"Max login failures must be between " + Realm.MIN_MAX_LOGIN_FAILURES
							+ " and " + Realm.MAX_MAX_LOGIN_FAILURES);
		}
		if (lockoutDurationSeconds < Realm.MIN_LOCKOUT_DURATION_SECONDS
				|| lockoutDurationSeconds > Realm.MAX_LOCKOUT_DURATION_SECONDS) {
			throw new IllegalArgumentException(
					"Lockout duration must be between " + Realm.MIN_LOCKOUT_DURATION_SECONDS
							+ " and " + Realm.MAX_LOCKOUT_DURATION_SECONDS + " seconds");
		}
		Realm existing = getById(id);
		return realmRepository.save(existing.withSecurityPolicy(
				passwordMinLength,
				passwordRequireUppercase,
				passwordRequireLowercase,
				passwordRequireDigit,
				passwordRequireSpecial,
				bruteForceEnabled,
				maxLoginFailures,
				lockoutDurationSeconds,
				mfaRequired,
				Instant.now(clock)
		));
	}

	@Transactional
	public Realm updateSelfServiceSettings(
			UUID id,
			boolean registrationEnabled,
			boolean emailVerificationRequired,
			boolean passwordResetEnabled
	) {
		Realm existing = getById(id);
		return realmRepository.save(existing.withSelfServiceSettings(
				registrationEnabled,
				emailVerificationRequired,
				passwordResetEnabled,
				Instant.now(clock)
		));
	}

	@Transactional
	public Realm setEnabled(UUID id, boolean enabled) {
		Realm existing = getById(id);
		if (!enabled && existing.isMaster()) {
			throw new IllegalStateException("Master realm cannot be disabled");
		}
		if (existing.enabled() == enabled) {
			return existing;
		}
		return realmRepository.save(existing.withEnabled(enabled, Instant.now(clock)));
	}

	@Transactional
	public void delete(UUID id) {
		Realm existing = getById(id);
		if (existing.isMaster()) {
			throw new IllegalStateException("Master realm cannot be deleted");
		}
		realmRepository.deleteById(id);
	}

	public Optional<Realm> findByName(String name) {
		if (name == null || name.isBlank()) {
			return Optional.empty();
		}
		return realmRepository.findByName(name);
	}

	public Realm getByName(String name) {
		return findByName(name)
				.orElseThrow(() -> new RealmNotFoundException("Realm not found: " + name));
	}

	public Optional<Realm> findById(UUID id) {
		if (id == null) {
			return Optional.empty();
		}
		return realmRepository.findById(id);
	}

	public Realm getById(UUID id) {
		return findById(id)
				.orElseThrow(() -> new RealmNotFoundException("Realm not found: " + id));
	}

	public List<Realm> findAll() {
		return realmRepository.findAllByOrderByNameAsc();
	}

	private static void validateSlug(String name) {
		if (name == null || name.isBlank()) {
			throw new IllegalArgumentException("Realm slug must not be blank");
		}
		if (name.length() > MAX_SLUG_LENGTH || !SLUG_PATTERN.matcher(name).matches()) {
			throw new IllegalArgumentException("Realm slug must contain only lowercase letters, digits, and single hyphens");
		}
	}

	private static String normalizeDisplayName(String displayName) {
		if (displayName == null || displayName.isBlank()) {
			throw new IllegalArgumentException("Realm display name must not be blank");
		}
		return displayName.trim();
	}

}
