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

	public Realm getById(UUID id) {
		return realmRepository.findById(id)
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
