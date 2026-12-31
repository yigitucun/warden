package com.yigitucun.warden.role.application;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.role.infrastructure.RoleQueryRepository;
import com.yigitucun.warden.role.infrastructure.RoleRepository;
import com.yigitucun.warden.role.infrastructure.UserRoleRepository;
import com.yigitucun.warden.user.application.UserService;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class RoleService {

	public static final int DEFAULT_PAGE_SIZE = 25;
	public static final int DEFAULT_CANDIDATE_LIMIT = 20;
	public static final int MAX_BULK_ASSIGN_SIZE = 50;
	private static final int MAX_PAGE_SIZE = 100;
	private static final int MAX_CANDIDATE_LIMIT = 50;
	private static final int MAX_NAME_LENGTH = 64;
	private static final int MAX_DESCRIPTION_LENGTH = 255;
	private static final Pattern ROLE_NAME_PATTERN = Pattern.compile("^[a-zA-Z0-9][a-zA-Z0-9._:-]*$");

	private final RoleRepository roleRepository;
	private final RoleQueryRepository roleQueryRepository;
	private final UserRoleRepository userRoleRepository;
	private final RealmService realmService;
	private final UserService userService;
	private final CacheInvalidationService cacheInvalidationService;
	private final @Nullable ApplicationEventPublisher eventPublisher;
	private final Clock clock;

	@Autowired
	public RoleService(
			RoleRepository roleRepository,
			RoleQueryRepository roleQueryRepository,
			UserRoleRepository userRoleRepository,
			RealmService realmService,
			UserService userService,
			CacheInvalidationService cacheInvalidationService,
			@Nullable ApplicationEventPublisher eventPublisher
	) {
		this(
				roleRepository,
				roleQueryRepository,
				userRoleRepository,
				realmService,
				userService,
				cacheInvalidationService,
				eventPublisher,
				Clock.systemUTC()
		);
	}

	public RoleService(
			RoleRepository roleRepository,
			RoleQueryRepository roleQueryRepository,
			UserRoleRepository userRoleRepository,
			RealmService realmService,
			UserService userService,
			CacheInvalidationService cacheInvalidationService
	) {
		this(
				roleRepository,
				roleQueryRepository,
				userRoleRepository,
				realmService,
				userService,
				cacheInvalidationService,
				null,
				Clock.systemUTC()
		);
	}

	RoleService(
			RoleRepository roleRepository,
			UserRoleRepository userRoleRepository,
			RealmService realmService,
			UserService userService,
			Clock clock
	) {
		this(roleRepository, null, userRoleRepository, realmService, userService, CacheInvalidationService.noop(), null, clock);
	}

	RoleService(
			RoleRepository roleRepository,
			UserRoleRepository userRoleRepository,
			RealmService realmService,
			UserService userService,
			CacheInvalidationService cacheInvalidationService,
			Clock clock
	) {
		this(roleRepository, null, userRoleRepository, realmService, userService, cacheInvalidationService, null, clock);
	}

	RoleService(
			RoleRepository roleRepository,
			RoleQueryRepository roleQueryRepository,
			UserRoleRepository userRoleRepository,
			RealmService realmService,
			UserService userService,
			CacheInvalidationService cacheInvalidationService,
			Clock clock
	) {
		this(roleRepository, roleQueryRepository, userRoleRepository, realmService, userService, cacheInvalidationService, null, clock);
	}

	RoleService(
			RoleRepository roleRepository,
			RoleQueryRepository roleQueryRepository,
			UserRoleRepository userRoleRepository,
			RealmService realmService,
			UserService userService,
			CacheInvalidationService cacheInvalidationService,
			@Nullable ApplicationEventPublisher eventPublisher,
			Clock clock
	) {
		this.roleRepository = roleRepository;
		this.roleQueryRepository = roleQueryRepository;
		this.userRoleRepository = userRoleRepository;
		this.realmService = realmService;
		this.userService = userService;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.eventPublisher = eventPublisher;
		this.clock = clock;
	}

	@Transactional
	public Role create(UUID realmId, String name, String description) {
		requireRealmId(realmId);
		String normalizedName = normalizeName(name);
		String normalizedDescription = normalizeDescription(description);

		if (this.roleRepository.existsByRealmIdAndName(realmId, normalizedName)) {
			throw new RoleAlreadyExistsException("Role already exists with name: " + normalizedName);
		}

		try {
			return this.roleRepository.save(Role.create(realmId, normalizedName, normalizedDescription, now()));
		}
		catch (DuplicateKeyException ex) {
			throw new RoleAlreadyExistsException("Role already exists with name: " + normalizedName, ex);
		}
	}

	@Transactional
	public Role getOrCreate(UUID realmId, String name, String description) {
		requireRealmId(realmId);
		String normalizedName = normalizeName(name);
		String normalizedDescription = normalizeDescription(description);
		Optional<Role> existing = this.roleRepository.findByRealmIdAndName(realmId, normalizedName);
		if (existing.isPresent()) {
			return existing.get();
		}
		if (this.roleQueryRepository != null) {
			this.roleQueryRepository.insertIfAbsent(realmId, normalizedName, normalizedDescription, now());
			return this.roleRepository.findByRealmIdAndName(realmId, normalizedName)
					.orElseThrow(() -> new IllegalStateException("Role not found after concurrent creation: " + normalizedName));
		}
		try {
			return create(realmId, normalizedName, normalizedDescription);
		}
		catch (RoleAlreadyExistsException | DuplicateKeyException ex) {
			return this.roleRepository.findByRealmIdAndName(realmId, normalizedName)
					.orElseThrow(() -> ex);
		}
	}

	@Transactional
	public Role updateDescription(UUID realmId, UUID roleId, String description) {
		requireRealmId(realmId);
		requireId(roleId, "Role ID");
		Role existing = getById(realmId, roleId);
		String normalizedDescription = normalizeDescription(description);
		if (java.util.Objects.equals(existing.description(), normalizedDescription)) {
			return existing;
		}
		return this.roleRepository.save(existing.withDescription(normalizedDescription));
	}

	public Optional<Role> findById(UUID realmId, UUID roleId) {
		requireRealmId(realmId);
		if (roleId == null) {
			return Optional.empty();
		}
		return this.roleRepository.findByRealmIdAndId(realmId, roleId);
	}

	public Role getById(UUID realmId, UUID roleId) {
		requireRealmId(realmId);
		requireId(roleId, "Role ID");
		return this.roleRepository.findByRealmIdAndId(realmId, roleId)
				.orElseThrow(() -> new RoleNotFoundException("Role not found: " + roleId));
	}

	public Optional<Role> findByName(UUID realmId, String name) {
		requireRealmId(realmId);
		if (name == null || name.isBlank()) {
			return Optional.empty();
		}
		return this.roleRepository.findByRealmIdAndName(realmId, name.trim());
	}

	public List<Role> findAllByRealm(UUID realmId) {
		requireRealmId(realmId);
		return this.roleRepository.findAllByRealmIdOrderByNameAsc(realmId);
	}

	public RolePage findPageByRealm(UUID realmId, String searchQuery, int page, int pageSize) {
		requireRealmId(realmId);
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();

		long totalItems = this.roleQueryRepository.countByRealm(realmId, normalizedQuery);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
		List<Role> items = totalItems == 0
				? List.of()
				: this.roleQueryRepository.findPageByRealm(
						realmId,
						normalizedQuery,
						safeSize,
						effectivePage * safeSize
				);
		return new RolePage(items, effectivePage, safeSize, totalItems, totalPages);
	}

	public boolean isProtectedSystemRole(Realm realm, Role role) {
		return realm != null && realm.isMaster() && role != null && Role.ADMIN_ROLE_NAME.equals(role.name());
	}

	@Transactional
	public void delete(UUID realmId, UUID roleId) {
		requireRealmId(realmId);
		requireId(roleId, "Role ID");
		Role existing = getById(realmId, roleId);
		Realm realm = this.realmService.getById(realmId);
		if (isProtectedSystemRole(realm, existing)) {
			throw new SystemRoleProtectedException("System role ADMIN in master realm cannot be deleted");
		}
		this.roleRepository.deleteByRealmIdAndId(realmId, existing.id());
		this.cacheInvalidationService.publishAndInvalidateLocal(
				CacheInvalidationService.CACHE_FORWARD_AUTH_USER,
				realmId.toString()
		);
	}

	@Transactional
	public void assignRoleToUser(UUID realmId, UUID userId, UUID roleId) {
		requireRealmId(realmId);
		requireId(userId, "User ID");
		requireId(roleId, "Role ID");
		this.userService.getById(realmId, userId);
		Role role = getById(realmId, roleId);
		this.userRoleRepository.assign(realmId, userId, role.id(), now());
		this.cacheInvalidationService.publishAndInvalidateLocal(
				CacheInvalidationService.CACHE_FORWARD_AUTH_USER,
				realmId + "/" + userId
		);
		if (isMasterAdminRole(realmId, role)) {
			evictSuperAdminCacheForUser(userId);
		}
	}

	@Transactional
	public List<Role> assignRolesToUser(UUID realmId, UUID userId, Collection<UUID> roleIds) {
		requireRealmId(realmId);
		requireId(userId, "User ID");
		List<UUID> uniqueIds = normalizeBulkIds(roleIds, "Role IDs");
		this.userService.getById(realmId, userId);
		List<Role> validatedRoles = new ArrayList<>(uniqueIds.size());
		for (UUID roleId : uniqueIds) {
			validatedRoles.add(getById(realmId, roleId));
		}
		Instant assignedAt = now();
		List<Role> addedRoles = new ArrayList<>();
		for (Role role : validatedRoles) {
			if (this.userRoleRepository.assign(realmId, userId, role.id(), assignedAt)) {
				addedRoles.add(role);
			}
		}
		if (!addedRoles.isEmpty()) {
			this.cacheInvalidationService.publishAndInvalidateLocal(
					CacheInvalidationService.CACHE_FORWARD_AUTH_USER,
					realmId + "/" + userId
			);
			boolean assignedMasterAdmin = addedRoles.stream().anyMatch(role -> isMasterAdminRole(realmId, role));
			if (assignedMasterAdmin) {
				evictSuperAdminCacheForUser(userId);
			}
		}
		return List.copyOf(addedRoles);
	}

	@Transactional
	public void removeRoleFromUser(UUID realmId, UUID userId, UUID roleId) {
		requireRealmId(realmId);
		requireId(userId, "User ID");
		requireId(roleId, "Role ID");
		this.userService.getById(realmId, userId);
		Role role = getById(realmId, roleId);
		this.userRoleRepository.unassign(realmId, userId, role.id());
		this.cacheInvalidationService.publishAndInvalidateLocal(
				CacheInvalidationService.CACHE_FORWARD_AUTH_USER,
				realmId + "/" + userId
		);
		if (isMasterAdminRole(realmId, role)) {
			evictSuperAdminCacheForUser(userId);
			if (this.eventPublisher != null) {
				this.eventPublisher.publishEvent(new MasterAdminRoleRevokedEvent(realmId, Set.of(userId)));
			}
		}
	}

	public List<Role> findRolesByUser(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireId(userId, "User ID");
		return this.userRoleRepository.findRolesByRealmIdAndUserId(realmId, userId);
	}

	public RolePage findRolesPageByUser(UUID realmId, UUID userId, String searchQuery, int page, int pageSize) {
		requireRealmId(realmId);
		requireId(userId, "User ID");
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();

		long totalItems = this.userRoleRepository.countRolesByRealmIdAndUserId(realmId, userId, normalizedQuery);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
		List<Role> items = totalItems == 0
				? List.of()
				: this.userRoleRepository.findRolesPageByRealmIdAndUserId(
						realmId,
						userId,
						normalizedQuery,
						safeSize,
						effectivePage * safeSize
				);
		return new RolePage(items, effectivePage, safeSize, totalItems, totalPages);
	}

	public List<Role> findRoleCandidatesForUser(UUID realmId, UUID userId, String searchQuery, int limit) {
		requireRealmId(realmId);
		requireId(userId, "User ID");
		int safeLimit = Math.clamp(limit <= 0 ? DEFAULT_CANDIDATE_LIMIT : limit, 1, MAX_CANDIDATE_LIMIT);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();
		return this.userRoleRepository.findRoleCandidatesByRealmIdAndUserId(realmId, userId, normalizedQuery, safeLimit);
	}

	public Set<UUID> findAssignedRoleIds(UUID realmId, UUID userId, Collection<UUID> roleIds) {
		requireRealmId(realmId);
		requireId(userId, "User ID");
		return this.userRoleRepository.findAssignedRoleIdsIn(realmId, userId, roleIds);
	}

	public List<String> findRoleNamesByUser(UUID realmId, UUID userId) {
		return findRolesByUser(realmId, userId).stream()
				.map(Role::name)
				.toList();
	}

	public boolean hasAnyUserWithRole(UUID realmId, UUID roleId) {
		requireRealmId(realmId);
		requireId(roleId, "Role ID");
		return this.userRoleRepository.hasAnyUserWithRole(realmId, roleId);
	}

	private boolean isMasterAdminRole(UUID realmId, Role role) {
		if (role == null || !Role.ADMIN_ROLE_NAME.equals(role.name())) {
			return false;
		}
		return this.realmService.findById(realmId)
				.map(Realm::isMaster)
				.orElse(false);
	}

	private void evictSuperAdminCacheForUser(UUID userId) {
		this.cacheInvalidationService.publishAndInvalidateLocal(
				CacheInvalidationService.CACHE_SUPER_ADMIN,
				userId.toString()
		);
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static void requireRealmId(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
	}

	private static void requireId(UUID id, String fieldName) {
		if (id == null) {
			throw new IllegalArgumentException(fieldName + " must not be null");
		}
	}

	private static List<UUID> normalizeBulkIds(Collection<UUID> ids, String fieldName) {
		if (ids == null || ids.isEmpty()) {
			throw new IllegalArgumentException(fieldName + " must not be empty");
		}
		LinkedHashSet<UUID> unique = new LinkedHashSet<>();
		for (UUID id : ids) {
			if (id != null) {
				unique.add(id);
			}
		}
		if (unique.isEmpty()) {
			throw new IllegalArgumentException(fieldName + " must not be empty");
		}
		if (unique.size() > MAX_BULK_ASSIGN_SIZE) {
			throw new IllegalArgumentException(fieldName + " must not exceed " + MAX_BULK_ASSIGN_SIZE + " items");
		}
		return List.copyOf(unique);
	}

	private static String normalizeName(String name) {
		if (name == null || name.isBlank()) {
			throw new IllegalArgumentException("Role name must not be blank");
		}
		String trimmed = name.trim();
		if (trimmed.length() > MAX_NAME_LENGTH || !ROLE_NAME_PATTERN.matcher(trimmed).matches()) {
			throw new IllegalArgumentException(
					"Role name must be 1 to 64 characters and contain only letters, digits, dots, underscores, colons, or hyphens");
		}
		return trimmed;
	}

	private static String normalizeDescription(String description) {
		if (description == null || description.isBlank()) {
			return null;
		}
		String trimmed = description.trim();
		if (trimmed.length() > MAX_DESCRIPTION_LENGTH) {
			throw new IllegalArgumentException("Role description must not exceed " + MAX_DESCRIPTION_LENGTH + " characters");
		}
		return trimmed;
	}

}
