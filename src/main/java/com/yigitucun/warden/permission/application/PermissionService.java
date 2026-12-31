package com.yigitucun.warden.permission.application;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

import com.yigitucun.warden.permission.domain.Permission;
import com.yigitucun.warden.permission.infrastructure.PermissionQueryRepository;
import com.yigitucun.warden.permission.infrastructure.PermissionRepository;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class PermissionService {

	public static final int DEFAULT_PAGE_SIZE = 25;
	public static final int DEFAULT_CANDIDATE_LIMIT = 20;
	public static final int MAX_BULK_ASSIGN_SIZE = 50;
	public static final int MAX_NAME_LENGTH = 128;
	public static final int MAX_DESCRIPTION_LENGTH = 500;
	private static final int MAX_PAGE_SIZE = 100;
	private static final int MAX_CANDIDATE_LIMIT = 50;
	private static final Pattern PERMISSION_NAME_PATTERN = Pattern.compile("^[a-z0-9][a-z0-9:._-]{0,127}$");

	private final PermissionRepository permissionRepository;
	private final PermissionQueryRepository permissionQueryRepository;
	private final RoleService roleService;
	private final Clock clock;

	@Autowired
	public PermissionService(
			PermissionRepository permissionRepository,
			PermissionQueryRepository permissionQueryRepository,
			RoleService roleService
	) {
		this(permissionRepository, permissionQueryRepository, roleService, Clock.systemUTC());
	}

	PermissionService(
			PermissionRepository permissionRepository,
			PermissionQueryRepository permissionQueryRepository,
			RoleService roleService,
			Clock clock
	) {
		this.permissionRepository = permissionRepository;
		this.permissionQueryRepository = permissionQueryRepository;
		this.roleService = roleService;
		this.clock = clock;
	}

	@Transactional
	public Permission create(UUID realmId, String name, String description) {
		requireRealmId(realmId);
		String normalizedName = normalizeName(name);
		String normalizedDescription = normalizeDescription(description);

		if (this.permissionRepository.existsByRealmIdAndName(realmId, normalizedName)) {
			throw new PermissionAlreadyExistsException("Permission already exists with name: " + normalizedName);
		}

		try {
			return this.permissionRepository.save(
					Permission.create(realmId, normalizedName, normalizedDescription, now())
			);
		}
		catch (DuplicateKeyException ex) {
			throw new PermissionAlreadyExistsException("Permission already exists with name: " + normalizedName, ex);
		}
	}

	@Transactional
	public Permission getOrCreate(UUID realmId, String name, String description) {
		requireRealmId(realmId);
		String normalizedName = normalizeName(name);
		return this.permissionRepository.findByRealmIdAndName(realmId, normalizedName)
				.orElseGet(() -> create(realmId, normalizedName, description));
	}

	@Transactional
	public Permission updateDescription(UUID realmId, UUID permissionId, String description) {
		requireRealmId(realmId);
		requireId(permissionId, "Permission ID");
		Permission existing = getById(realmId, permissionId);
		String normalizedDescription = normalizeDescription(description);
		if (Objects.equals(existing.description(), normalizedDescription)) {
			return existing;
		}
		return this.permissionRepository.save(existing.withDescription(normalizedDescription, now()));
	}

	@Transactional
	public void delete(UUID realmId, UUID permissionId) {
		requireRealmId(realmId);
		requireId(permissionId, "Permission ID");
		Permission existing = getById(realmId, permissionId);
		this.permissionRepository.deleteByRealmIdAndId(realmId, existing.id());
	}

	public Optional<Permission> findById(UUID realmId, UUID permissionId) {
		requireRealmId(realmId);
		if (permissionId == null) {
			return Optional.empty();
		}
		return this.permissionRepository.findByRealmIdAndId(realmId, permissionId);
	}

	public Permission getById(UUID realmId, UUID permissionId) {
		requireRealmId(realmId);
		requireId(permissionId, "Permission ID");
		return this.permissionRepository.findByRealmIdAndId(realmId, permissionId)
				.orElseThrow(() -> new PermissionNotFoundException("Permission not found: " + permissionId));
	}

	public Optional<Permission> findByName(UUID realmId, String name) {
		requireRealmId(realmId);
		if (name == null || name.isBlank()) {
			return Optional.empty();
		}
		String normalized = name.trim().toLowerCase(Locale.ROOT);
		return this.permissionRepository.findByRealmIdAndName(realmId, normalized);
	}

	public Permission getByName(UUID realmId, String name) {
		requireRealmId(realmId);
		String normalized = normalizeName(name);
		return this.permissionRepository.findByRealmIdAndName(realmId, normalized)
				.orElseThrow(() -> new PermissionNotFoundException("Permission not found: " + normalized));
	}

	public List<Permission> findAllByRealm(UUID realmId) {
		requireRealmId(realmId);
		return this.permissionRepository.findAllByRealmIdOrderByNameAsc(realmId);
	}

	public List<PermissionSummary> findSummariesByRealm(UUID realmId, String searchQuery) {
		requireRealmId(realmId);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();
		return this.permissionQueryRepository.findSummariesByRealm(realmId, normalizedQuery);
	}

	public PermissionSummaryPage findSummariesPageByRealm(
			UUID realmId,
			String searchQuery,
			int page,
			int pageSize
	) {
		requireRealmId(realmId);
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();

		long totalItems = this.permissionQueryRepository.countByRealm(realmId, normalizedQuery);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
		List<PermissionSummary> items = totalItems == 0
				? List.of()
				: this.permissionQueryRepository.findSummariesPageByRealm(
						realmId,
						normalizedQuery,
						safeSize,
						effectivePage * safeSize
				);
		return new PermissionSummaryPage(items, effectivePage, safeSize, totalItems, totalPages);
	}

	public long countRolesWithPermission(UUID realmId, UUID permissionId) {
		requireRealmId(realmId);
		requireId(permissionId, "Permission ID");
		return this.permissionQueryRepository.countRolesByRealmAndPermission(realmId, permissionId);
	}

	public Map<UUID, Long> countRolesWithPermissions(UUID realmId, Collection<UUID> permissionIds) {
		requireRealmId(realmId);
		if (permissionIds == null || permissionIds.isEmpty()) {
			return Map.of();
		}
		return this.permissionQueryRepository.countRolesByRealmAndPermissions(realmId, permissionIds);
	}

	@Transactional
	public boolean assignPermissionToRole(UUID realmId, UUID roleId, UUID permissionId) {
		requireRealmId(realmId);
		requireId(roleId, "Role ID");
		requireId(permissionId, "Permission ID");
		Role role = this.roleService.getById(realmId, roleId);
		Permission permission = getById(realmId, permissionId);
		return this.permissionQueryRepository.assignToRole(realmId, role.id(), permission.id(), now());
	}

	@Transactional
	public List<Permission> assignPermissionsToRole(UUID realmId, UUID roleId, Collection<UUID> permissionIds) {
		requireRealmId(realmId);
		requireId(roleId, "Role ID");
		List<UUID> uniqueIds = normalizeBulkIds(permissionIds, "Permission IDs");
		Role role = this.roleService.getById(realmId, roleId);
		List<Permission> validated = new ArrayList<>(uniqueIds.size());
		for (UUID permissionId : uniqueIds) {
			validated.add(getById(realmId, permissionId));
		}
		Instant assignedAt = now();
		List<Permission> added = new ArrayList<>();
		for (Permission permission : validated) {
			if (this.permissionQueryRepository.assignToRole(realmId, role.id(), permission.id(), assignedAt)) {
				added.add(permission);
			}
		}
		return List.copyOf(added);
	}

	@Transactional
	public boolean revokePermissionFromRole(UUID realmId, UUID roleId, UUID permissionId) {
		requireRealmId(realmId);
		requireId(roleId, "Role ID");
		requireId(permissionId, "Permission ID");
		Role role = this.roleService.getById(realmId, roleId);
		Permission permission = getById(realmId, permissionId);
		return this.permissionQueryRepository.revokeFromRole(realmId, role.id(), permission.id());
	}

	public List<Permission> findPermissionsByRole(UUID realmId, UUID roleId) {
		requireRealmId(realmId);
		requireId(roleId, "Role ID");
		this.roleService.getById(realmId, roleId);
		return this.permissionQueryRepository.findPermissionsByRealmAndRole(realmId, roleId);
	}

	public List<String> findPermissionNamesByRole(UUID realmId, UUID roleId) {
		return findPermissionsByRole(realmId, roleId).stream()
				.map(Permission::name)
				.toList();
	}

	public Map<UUID, List<String>> findPermissionNamesByRoleForRealm(UUID realmId) {
		requireRealmId(realmId);
		return this.permissionQueryRepository.findPermissionNamesByRoleForRealm(realmId);
	}

	public List<Permission> findRolePermissionCandidates(
			UUID realmId,
			UUID roleId,
			String searchQuery,
			int limit
	) {
		requireRealmId(realmId);
		requireId(roleId, "Role ID");
		this.roleService.getById(realmId, roleId);
		int safeLimit = Math.clamp(limit <= 0 ? DEFAULT_CANDIDATE_LIMIT : limit, 1, MAX_CANDIDATE_LIMIT);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();
		return this.permissionQueryRepository.findRolePermissionCandidates(realmId, roleId, normalizedQuery, safeLimit);
	}

	public List<String> findEffectivePermissionNamesByUser(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireId(userId, "User ID");
		return this.permissionQueryRepository.findEffectivePermissionNamesByRealmAndUser(realmId, userId);
	}

	public static String normalizeName(String rawName) {
		if (rawName == null || rawName.isBlank()) {
			throw new IllegalArgumentException("Permission name must not be blank");
		}
		String normalized = rawName.trim().toLowerCase(Locale.ROOT);
		if (normalized.length() > MAX_NAME_LENGTH || !PERMISSION_NAME_PATTERN.matcher(normalized).matches()) {
			throw new IllegalArgumentException(
					"Permission name must be 1 to 128 characters, start with a lowercase letter or digit, "
							+ "and contain only lowercase letters, digits, colons, dots, underscores, or hyphens");
		}
		return normalized;
	}

	public static String normalizeDescription(String description) {
		if (description == null || description.isBlank()) {
			return null;
		}
		String trimmed = description.trim();
		if (trimmed.length() > MAX_DESCRIPTION_LENGTH) {
			throw new IllegalArgumentException(
					"Permission description must not exceed " + MAX_DESCRIPTION_LENGTH + " characters");
		}
		return trimmed;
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

}
