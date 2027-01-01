package com.yigitucun.warden.delegatedadmin.application;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.delegatedadmin.domain.DelegatedAdminAccessLevel;
import com.yigitucun.warden.delegatedadmin.domain.DelegatedRealmAdmin;
import com.yigitucun.warden.delegatedadmin.infrastructure.DelegatedRealmAdminQueryRepository;
import com.yigitucun.warden.delegatedadmin.infrastructure.DelegatedRealmAdminRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import com.yigitucun.warden.delegatedadmin.infrastructure.DelegatedAdminRuntimeHints;
import org.springframework.context.annotation.ImportRuntimeHints;

@ImportRuntimeHints(DelegatedAdminRuntimeHints.class)
@Service
@Transactional(readOnly = true)
public class DelegatedRealmAdminService {

	private static final int DEFAULT_CANDIDATE_LIMIT = 50;

	private final DelegatedRealmAdminRepository repository;
	private final DelegatedRealmAdminQueryRepository queryRepository;
	private final RealmService realmService;
	private final UserService userService;
	private final Clock clock;

	@Autowired
	public DelegatedRealmAdminService(
			DelegatedRealmAdminRepository repository,
			DelegatedRealmAdminQueryRepository queryRepository,
			RealmService realmService,
			UserService userService
	) {
		this(repository, queryRepository, realmService, userService, Clock.systemUTC());
	}

	DelegatedRealmAdminService(
			DelegatedRealmAdminRepository repository,
			DelegatedRealmAdminQueryRepository queryRepository,
			RealmService realmService,
			UserService userService,
			Clock clock
	) {
		this.repository = repository;
		this.queryRepository = queryRepository;
		this.realmService = realmService;
		this.userService = userService;
		this.clock = clock;
	}

	@Transactional
	public DelegatedRealmAdminView grant(
			UUID targetRealmId,
			UUID userId,
			DelegatedAdminAccessLevel accessLevel,
			@Nullable UUID grantedByUserId
	) {
		if (targetRealmId == null) {
			throw new DelegatedAdminValidationException("Target realm ID must not be null");
		}
		if (userId == null) {
			throw new DelegatedAdminValidationException("User ID must not be null");
		}
		if (accessLevel == null) {
			throw new DelegatedAdminValidationException("Access level must not be null");
		}

		Realm targetRealm = this.realmService.getById(targetRealmId);
		if (targetRealm.isMaster()) {
			throw new DelegatedAdminValidationException(
					"Delegated admin assignments cannot target the master realm");
		}

		Realm masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseThrow(() -> new DelegatedAdminValidationException("Master realm not found"));

		User user = this.userService.findById(masterRealm.id(), userId)
				.orElseThrow(() -> new DelegatedAdminValidationException(
						"Delegated admin user must belong to the master realm"));

		if (this.repository.existsByUserIdAndTargetRealmId(user.id(), targetRealm.id())) {
			throw new DelegatedAdminConflictException(
					"User '" + user.username() + "' is already assigned as a delegated admin for realm '"
							+ targetRealm.name() + "'");
		}

		UUID resolvedGrantedBy = null;
		if (grantedByUserId != null) {
			resolvedGrantedBy = this.userService.findById(masterRealm.id(), grantedByUserId)
					.map(User::id)
					.orElse(null);
		}

		Instant now = Instant.now(this.clock);
		try {
			this.repository.save(DelegatedRealmAdmin.create(
					user.id(), targetRealm.id(), accessLevel, resolvedGrantedBy, now));
		}
		catch (DuplicateKeyException ex) {
			throw new DelegatedAdminConflictException(
					"User '" + user.username() + "' is already assigned as a delegated admin for realm '"
							+ targetRealm.name() + "'");
		}

		return this.queryRepository.findViewByTargetRealmIdAndUserId(targetRealm.id(), user.id())
				.orElseThrow(() -> new DelegatedAdminNotFoundException("Delegated admin assignment not found"));
	}

	@Transactional
	public DelegatedRealmAdminView updateAccessLevel(
			UUID targetRealmId,
			UUID userId,
			DelegatedAdminAccessLevel newAccessLevel
	) {
		if (targetRealmId == null || userId == null) {
			throw new DelegatedAdminValidationException("Target realm ID and user ID must not be null");
		}
		if (newAccessLevel == null) {
			throw new DelegatedAdminValidationException("Access level must not be null");
		}

		Realm targetRealm = this.realmService.getById(targetRealmId);
		if (targetRealm.isMaster()) {
			throw new DelegatedAdminValidationException(
					"Delegated admin assignments cannot target the master realm");
		}

		DelegatedRealmAdmin existing = this.repository.findByUserIdAndTargetRealmId(userId, targetRealm.id())
				.orElseThrow(() -> new DelegatedAdminNotFoundException(
						"Delegated admin assignment not found for user " + userId + " in realm " + targetRealm.name()));

		this.repository.save(existing.withAccessLevel(newAccessLevel, Instant.now(this.clock)));
		return this.queryRepository.findViewByTargetRealmIdAndUserId(targetRealm.id(), userId)
				.orElseThrow(() -> new DelegatedAdminNotFoundException("Delegated admin assignment not found"));
	}

	@Transactional
	public DelegatedRealmAdminView revoke(UUID targetRealmId, UUID userId) {
		if (targetRealmId == null || userId == null) {
			throw new DelegatedAdminValidationException("Target realm ID and user ID must not be null");
		}

		Realm targetRealm = this.realmService.getById(targetRealmId);
		if (targetRealm.isMaster()) {
			throw new DelegatedAdminValidationException(
					"Delegated admin assignments cannot target the master realm");
		}

		DelegatedRealmAdminView existingView = this.queryRepository
				.findViewByTargetRealmIdAndUserId(targetRealm.id(), userId)
				.orElseThrow(() -> new DelegatedAdminNotFoundException(
						"Delegated admin assignment not found for user " + userId + " in realm " + targetRealm.name()));

		this.repository.deleteByTargetRealmIdAndId(targetRealm.id(), existingView.id());
		return existingView;
	}

	public List<DelegatedRealmAdminView> listByTargetRealm(UUID targetRealmId) {
		if (targetRealmId == null) {
			return List.of();
		}
		return this.queryRepository.findViewsByTargetRealmId(targetRealmId);
	}

	public Optional<DelegatedAdminAccessLevel> findAccessLevel(UUID userId, String targetRealmSlug) {
		if (userId == null || targetRealmSlug == null || targetRealmSlug.isBlank()) {
			return Optional.empty();
		}
		if (Realm.MASTER_NAME.equals(targetRealmSlug)) {
			return Optional.empty();
		}
		return this.queryRepository.findAccessLevelByUserIdAndRealmSlug(userId, targetRealmSlug);
	}

	public boolean hasAnyGrant(UUID userId) {
		if (userId == null) {
			return false;
		}
		return this.queryRepository.hasAnyNonMasterGrant(userId);
	}

	public List<Realm> findAssignedRealms(UUID userId) {
		if (userId == null) {
			return List.of();
		}
		List<UUID> realmIds = this.queryRepository.findAllAssignedRealmIds(userId);
		return loadRealms(realmIds);
	}

	public List<Realm> searchAssignedRealms(UUID userId, String searchQuery, int limit) {
		if (userId == null) {
			return List.of();
		}
		int safeLimit = Math.clamp(limit <= 0 ? RealmService.DEFAULT_SEARCH_LIMIT : limit, 1, 50);
		List<UUID> realmIds = this.queryRepository.findAssignedRealmIds(userId, searchQuery, safeLimit);
		return loadRealms(realmIds);
	}

	public List<User> findMasterUserCandidates(UUID targetRealmId, String searchQuery, int limit) {
		if (targetRealmId == null) {
			return List.of();
		}
		Optional<Realm> masterOpt = this.realmService.findByName(Realm.MASTER_NAME);
		if (masterOpt.isEmpty()) {
			return List.of();
		}
		Realm master = masterOpt.get();
		int safeLimit = Math.clamp(limit <= 0 ? DEFAULT_CANDIDATE_LIMIT : limit, 1, 100);
		List<UUID> candidateIds = this.queryRepository.findCandidateMasterUserIds(
				master.id(), targetRealmId, searchQuery, safeLimit);
		List<User> result = new ArrayList<>(candidateIds.size());
		for (UUID candidateId : candidateIds) {
			this.userService.findById(master.id(), candidateId).ifPresent(result::add);
		}
		return List.copyOf(result);
	}

	private List<Realm> loadRealms(List<UUID> realmIds) {
		List<Realm> realms = new ArrayList<>(realmIds.size());
		for (UUID realmId : realmIds) {
			this.realmService.findById(realmId)
					.filter(realm -> !realm.isMaster())
					.ifPresent(realms::add);
		}
		return List.copyOf(realms);
	}

}
