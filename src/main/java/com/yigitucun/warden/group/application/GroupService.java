package com.yigitucun.warden.group.application;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Pattern;

import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.group.infrastructure.GroupQueryRepository;
import com.yigitucun.warden.group.infrastructure.GroupRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.MasterAdminRoleRevokedEvent;
import com.yigitucun.warden.role.application.RolePage;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserPage;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class GroupService {

	public static final int DEFAULT_PAGE_SIZE = 25;
	public static final int DEFAULT_CANDIDATE_LIMIT = 20;
	public static final int MAX_BULK_ASSIGN_SIZE = 50;
	private static final int MAX_PAGE_SIZE = 100;
	private static final int MAX_CANDIDATE_LIMIT = 50;
	private static final int MAX_NAME_LENGTH = 64;
	private static final int MAX_SCIM_GROUP_NAME_LENGTH = 255;
	private static final int MAX_SCIM_EXTERNAL_ID_LENGTH = 255;
	private static final int MAX_DESCRIPTION_LENGTH = 255;
	private static final Pattern GROUP_NAME_PATTERN = Pattern.compile("^[a-zA-Z0-9][a-zA-Z0-9._:-]*$");

	private final GroupRepository groupRepository;
	private final GroupQueryRepository groupQueryRepository;
	private final RealmService realmService;
	private final UserService userService;
	private final RoleService roleService;
	private final CacheInvalidationService cacheInvalidationService;
	private final @Nullable ApplicationEventPublisher eventPublisher;
	private final Clock clock;

	@Autowired
	public GroupService(
			GroupRepository groupRepository,
			GroupQueryRepository groupQueryRepository,
			RealmService realmService,
			UserService userService,
			RoleService roleService,
			CacheInvalidationService cacheInvalidationService,
			@Nullable ApplicationEventPublisher eventPublisher
	) {
		this(
				groupRepository,
				groupQueryRepository,
				realmService,
				userService,
				roleService,
				cacheInvalidationService,
				eventPublisher,
				Clock.systemUTC()
		);
	}

	public GroupService(
			GroupRepository groupRepository,
			GroupQueryRepository groupQueryRepository,
			RealmService realmService,
			UserService userService,
			RoleService roleService,
			CacheInvalidationService cacheInvalidationService
	) {
		this(
				groupRepository,
				groupQueryRepository,
				realmService,
				userService,
				roleService,
				cacheInvalidationService,
				null,
				Clock.systemUTC()
		);
	}

	GroupService(
			GroupRepository groupRepository,
			GroupQueryRepository groupQueryRepository,
			RealmService realmService,
			UserService userService,
			RoleService roleService,
			Clock clock
	) {
		this(groupRepository, groupQueryRepository, realmService, userService, roleService, CacheInvalidationService.noop(), null, clock);
	}

	GroupService(
			GroupRepository groupRepository,
			GroupQueryRepository groupQueryRepository,
			RealmService realmService,
			UserService userService,
			RoleService roleService,
			CacheInvalidationService cacheInvalidationService,
			Clock clock
	) {
		this(groupRepository, groupQueryRepository, realmService, userService, roleService, cacheInvalidationService, null, clock);
	}

	GroupService(
			GroupRepository groupRepository,
			GroupQueryRepository groupQueryRepository,
			RealmService realmService,
			UserService userService,
			RoleService roleService,
			CacheInvalidationService cacheInvalidationService,
			@Nullable ApplicationEventPublisher eventPublisher,
			Clock clock
	) {
		this.groupRepository = groupRepository;
		this.groupQueryRepository = groupQueryRepository;
		this.realmService = realmService;
		this.userService = userService;
		this.roleService = roleService;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.eventPublisher = eventPublisher;
		this.clock = clock;
	}

	@Transactional
	public Group create(UUID realmId, String name, String description) {
		requireRealmId(realmId);
		this.realmService.getById(realmId);
		String normalizedName = normalizeName(name);
		String normalizedDescription = normalizeDescription(description);

		if (this.groupRepository.existsByRealmIdAndName(realmId, normalizedName)) {
			throw new GroupAlreadyExistsException("Group already exists with name: " + normalizedName);
		}

		try {
			return this.groupRepository.save(Group.create(realmId, normalizedName, normalizedDescription, now()));
		}
		catch (DuplicateKeyException ex) {
			throw new GroupAlreadyExistsException("Group already exists with name: " + normalizedName, ex);
		}
	}

	@Transactional
	public Group update(UUID realmId, UUID groupId, String name, String description) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		String normalizedName = normalizeName(name);
		String normalizedDescription = normalizeDescription(description);

		Group existing = getById(realmId, groupId);
		boolean nameChanged = !Objects.equals(existing.name(), normalizedName);
		if (nameChanged && this.groupRepository.existsByRealmIdAndName(realmId, normalizedName)) {
			throw new GroupAlreadyExistsException("Group already exists with name: " + normalizedName);
		}

		try {
			Group saved = this.groupRepository.save(existing.withDetails(normalizedName, normalizedDescription, now()));
			if (nameChanged) {
				evictForwardAuthRealm(realmId);
			}
			return saved;
		}
		catch (DuplicateKeyException ex) {
			throw new GroupAlreadyExistsException("Group already exists with name: " + normalizedName, ex);
		}
	}

	@Transactional
	public Group createScimGroup(UUID realmId, String displayName, String scimExternalId) {
		requireRealmId(realmId);
		this.realmService.getById(realmId);
		String normalizedName = normalizeScimGroupName(displayName);
		String normalizedExternalId = normalizeScimExternalId(scimExternalId);

		if (existsByNameIgnoreCase(realmId, normalizedName, null)) {
			throw new GroupAlreadyExistsException("Group already exists with displayName: " + normalizedName);
		}
		if (normalizedExternalId != null && existsByScimExternalId(realmId, normalizedExternalId, null)) {
			throw new GroupAlreadyExistsException("Group already exists with externalId: " + normalizedExternalId);
		}

		try {
			return this.groupRepository.save(Group.createForScim(realmId, normalizedName, normalizedExternalId, now()));
		}
		catch (DuplicateKeyException ex) {
			throw new GroupAlreadyExistsException("Group already exists in realm", ex);
		}
	}

	@Transactional
	public Group updateScimGroup(UUID realmId, UUID groupId, String displayName, String scimExternalId) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		String normalizedName = normalizeScimGroupName(displayName);
		String normalizedExternalId = normalizeScimExternalId(scimExternalId);

		Group existing = getById(realmId, groupId);
		boolean nameChanged = !Objects.equals(existing.name(), normalizedName);
		if (nameChanged && existsByNameIgnoreCase(realmId, normalizedName, existing.id())) {
			throw new GroupAlreadyExistsException("Group already exists with displayName: " + normalizedName);
		}
		boolean externalIdChanged = !Objects.equals(existing.scimExternalId(), normalizedExternalId);
		if (externalIdChanged && normalizedExternalId != null
				&& existsByScimExternalId(realmId, normalizedExternalId, existing.id())) {
			throw new GroupAlreadyExistsException("Group already exists with externalId: " + normalizedExternalId);
		}

		try {
			Group saved = this.groupRepository.save(existing.withScimAttributes(normalizedName, normalizedExternalId, now()));
			if (nameChanged) {
				evictForwardAuthRealm(realmId);
			}
			return saved;
		}
		catch (DuplicateKeyException ex) {
			throw new GroupAlreadyExistsException("Group already exists in realm", ex);
		}
	}

	public Optional<Group> findByScimExternalId(UUID realmId, String scimExternalId) {
		requireRealmId(realmId);
		if (scimExternalId == null || scimExternalId.isBlank()) {
			return Optional.empty();
		}
		return this.groupRepository.findByRealmIdAndScimExternalId(realmId, scimExternalId.trim());
	}

	@Transactional
	public void delete(UUID realmId, UUID groupId) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		Group existing = getById(realmId, groupId);
		boolean masterAdminGroup = isMasterAdminGroup(realmId, existing.id());
		List<UUID> affectedMemberIds = masterAdminGroup ? findMemberIds(realmId, existing.id()) : List.of();
		this.groupRepository.deleteByRealmIdAndId(realmId, existing.id());
		evictForwardAuthRealm(realmId);
		if (masterAdminGroup) {
			evictAllSuperAdminCache();
			publishMasterAdminRevoked(realmId, affectedMemberIds);
		}
	}

	public Optional<Group> findById(UUID realmId, UUID groupId) {
		requireRealmId(realmId);
		if (groupId == null) {
			return Optional.empty();
		}
		return this.groupRepository.findByRealmIdAndId(realmId, groupId);
	}

	public Group getById(UUID realmId, UUID groupId) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		return this.groupRepository.findByRealmIdAndId(realmId, groupId)
				.orElseThrow(() -> new GroupNotFoundException("Group not found: " + groupId));
	}

	public Optional<Group> findByName(UUID realmId, String name) {
		requireRealmId(realmId);
		if (name == null || name.isBlank()) {
			return Optional.empty();
		}
		return this.groupRepository.findByRealmIdAndName(realmId, name.trim());
	}

	public List<Group> findAllByRealm(UUID realmId) {
		requireRealmId(realmId);
		return this.groupRepository.findAllByRealmIdOrderByNameAsc(realmId);
	}

	public List<GroupSummary> findSummariesByRealm(UUID realmId, String searchQuery) {
		requireRealmId(realmId);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();
		return this.groupQueryRepository.findSummariesByRealm(realmId, normalizedQuery);
	}

	public GroupSummaryPage findSummariesPage(UUID realmId, String searchQuery, int page, int pageSize) {
		requireRealmId(realmId);
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();

		long totalItems = this.groupQueryRepository.countByRealm(realmId, normalizedQuery);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
		List<GroupSummary> items = totalItems == 0
				? List.of()
				: this.groupQueryRepository.findSummariesPageByRealm(
						realmId,
						normalizedQuery,
						safeSize,
						effectivePage * safeSize
				);
		return new GroupSummaryPage(items, effectivePage, safeSize, totalItems, totalPages);
	}

	@Transactional
	public void addMember(UUID realmId, UUID groupId, UUID userId) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		requireId(userId, "User ID");
		Group group = getById(realmId, groupId);
		User user = this.userService.getById(realmId, userId);
		this.groupQueryRepository.addMember(realmId, group.id(), user.id());
		evictForwardAuthUser(realmId, user.id());
		if (isMasterAdminGroup(realmId, group.id())) {
			evictSuperAdminCacheForUser(user.id());
		}
	}

	@Transactional
	public boolean addMemberIfAbsent(UUID realmId, UUID groupId, UUID userId) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		requireId(userId, "User ID");
		Group group = getById(realmId, groupId);
		User user = this.userService.getById(realmId, userId);
		boolean added = this.groupQueryRepository.addMember(realmId, group.id(), user.id());
		if (added) {
			evictForwardAuthUser(realmId, user.id());
			if (isMasterAdminGroup(realmId, group.id())) {
				evictSuperAdminCacheForUser(user.id());
			}
		}
		return added;
	}

	@Transactional
	public List<User> addMembers(UUID realmId, UUID groupId, Collection<UUID> userIds) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		List<UUID> uniqueIds = normalizeBulkIds(userIds, "User IDs");
		Group group = getById(realmId, groupId);
		List<User> validatedUsers = new ArrayList<>(uniqueIds.size());
		for (UUID userId : uniqueIds) {
			validatedUsers.add(this.userService.getById(realmId, userId));
		}
		boolean masterAdminGroup = isMasterAdminGroup(realmId, group.id());
		List<User> addedUsers = new ArrayList<>();
		for (User user : validatedUsers) {
			if (this.groupQueryRepository.addMember(realmId, group.id(), user.id())) {
				addedUsers.add(user);
				evictForwardAuthUser(realmId, user.id());
				if (masterAdminGroup) {
					evictSuperAdminCacheForUser(user.id());
				}
			}
		}
		return List.copyOf(addedUsers);
	}

	@Transactional
	public List<Group> addUserToGroups(UUID realmId, UUID userId, Collection<UUID> groupIds) {
		requireRealmId(realmId);
		requireId(userId, "User ID");
		List<UUID> uniqueIds = normalizeBulkIds(groupIds, "Group IDs");
		User user = this.userService.getById(realmId, userId);
		List<Group> validatedGroups = new ArrayList<>(uniqueIds.size());
		for (UUID groupId : uniqueIds) {
			validatedGroups.add(getById(realmId, groupId));
		}
		List<Group> addedGroups = new ArrayList<>();
		for (Group group : validatedGroups) {
			if (this.groupQueryRepository.addMember(realmId, group.id(), user.id())) {
				addedGroups.add(group);
			}
		}
		if (!addedGroups.isEmpty()) {
			evictForwardAuthUser(realmId, user.id());
			if (isMasterRealm(realmId)) {
				evictSuperAdminCacheForUser(user.id());
			}
		}
		return List.copyOf(addedGroups);
	}

	@Transactional
	public void removeMember(UUID realmId, UUID groupId, UUID userId) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		requireId(userId, "User ID");
		Group group = getById(realmId, groupId);
		User user = this.userService.getById(realmId, userId);
		boolean masterAdminGroup = isMasterAdminGroup(realmId, group.id());
		this.groupQueryRepository.removeMember(realmId, group.id(), user.id());
		evictForwardAuthUser(realmId, user.id());
		if (masterAdminGroup) {
			evictSuperAdminCacheForUser(user.id());
			publishMasterAdminRevoked(realmId, List.of(user.id()));
		}
	}

	@Transactional
	public boolean removeMemberIfPresent(UUID realmId, UUID groupId, UUID userId) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		requireId(userId, "User ID");
		Group group = getById(realmId, groupId);
		boolean masterAdminGroup = isMasterAdminGroup(realmId, group.id());
		boolean removed = this.groupQueryRepository.removeMemberIfPresent(realmId, group.id(), userId);
		if (removed) {
			evictForwardAuthUser(realmId, userId);
			if (masterAdminGroup) {
				evictSuperAdminCacheForUser(userId);
				publishMasterAdminRevoked(realmId, List.of(userId));
			}
		}
		return removed;
	}

	public List<User> findMembers(UUID realmId, UUID groupId) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		Group group = getById(realmId, groupId);
		return this.groupQueryRepository.findMembersByRealmAndGroup(realmId, group.id());
	}

	public UserPage findMembersPage(UUID realmId, UUID groupId, String searchQuery, int page, int pageSize) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		Group group = getById(realmId, groupId);
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();

		long totalItems = this.groupQueryRepository.countMembersByRealmAndGroup(realmId, group.id(), normalizedQuery);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
		List<User> items = totalItems == 0
				? List.of()
				: this.groupQueryRepository.findMembersPageByRealmAndGroup(
						realmId,
						group.id(),
						normalizedQuery,
						safeSize,
						effectivePage * safeSize
				);
		return new UserPage(items, effectivePage, safeSize, totalItems, totalPages);
	}

	public List<User> findMemberCandidates(UUID realmId, UUID groupId, String searchQuery, int limit) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		Group group = getById(realmId, groupId);
		int safeLimit = Math.clamp(limit <= 0 ? DEFAULT_CANDIDATE_LIMIT : limit, 1, MAX_CANDIDATE_LIMIT);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();
		return this.groupQueryRepository.findMemberCandidatesByRealmAndGroup(realmId, group.id(), normalizedQuery, safeLimit);
	}

	public List<Group> findGroupsByUser(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireId(userId, "User ID");
		return this.groupQueryRepository.findGroupsByRealmAndUser(realmId, userId);
	}

	public GroupPage findGroupsPageByUser(UUID realmId, UUID userId, String searchQuery, int page, int pageSize) {
		requireRealmId(realmId);
		requireId(userId, "User ID");
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();

		long totalItems = this.groupQueryRepository.countGroupsByRealmAndUser(realmId, userId, normalizedQuery);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
		List<Group> items = totalItems == 0
				? List.of()
				: this.groupQueryRepository.findGroupsPageByRealmAndUser(
						realmId,
						userId,
						normalizedQuery,
						safeSize,
						effectivePage * safeSize
				);
		return new GroupPage(items, effectivePage, safeSize, totalItems, totalPages);
	}

	public List<Group> findGroupCandidatesForUser(UUID realmId, UUID userId, String searchQuery, int limit) {
		requireRealmId(realmId);
		requireId(userId, "User ID");
		int safeLimit = Math.clamp(limit <= 0 ? DEFAULT_CANDIDATE_LIMIT : limit, 1, MAX_CANDIDATE_LIMIT);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();
		return this.groupQueryRepository.findGroupCandidatesByRealmAndUser(realmId, userId, normalizedQuery, safeLimit);
	}

	public List<String> findGroupNamesByUser(UUID realmId, UUID userId) {
		return findGroupsByUser(realmId, userId).stream()
				.map(Group::name)
				.distinct()
				.sorted()
				.toList();
	}

	@Transactional
	public void addRole(UUID realmId, UUID groupId, UUID roleId) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		requireId(roleId, "Role ID");
		Group group = getById(realmId, groupId);
		Role role = this.roleService.getById(realmId, roleId);
		this.groupQueryRepository.addRole(realmId, group.id(), role.id());
		evictForwardAuthRealm(realmId);
		if (isMasterRealm(realmId) && Role.ADMIN_ROLE_NAME.equals(role.name())) {
			evictAllSuperAdminCache();
		}
	}

	@Transactional
	public List<Role> addRoles(UUID realmId, UUID groupId, Collection<UUID> roleIds) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		List<UUID> uniqueIds = normalizeBulkIds(roleIds, "Role IDs");
		Group group = getById(realmId, groupId);
		List<Role> validatedRoles = new ArrayList<>(uniqueIds.size());
		for (UUID roleId : uniqueIds) {
			validatedRoles.add(this.roleService.getById(realmId, roleId));
		}
		List<Role> addedRoles = new ArrayList<>();
		for (Role role : validatedRoles) {
			if (this.groupQueryRepository.addRole(realmId, group.id(), role.id())) {
				addedRoles.add(role);
			}
		}
		if (!addedRoles.isEmpty()) {
			evictForwardAuthRealm(realmId);
			if (isMasterRealm(realmId)
					&& addedRoles.stream().anyMatch(role -> Role.ADMIN_ROLE_NAME.equals(role.name()))) {
				evictAllSuperAdminCache();
			}
		}
		return List.copyOf(addedRoles);
	}

	@Transactional
	public void removeRole(UUID realmId, UUID groupId, UUID roleId) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		requireId(roleId, "Role ID");
		Group group = getById(realmId, groupId);
		Role role = this.roleService.getById(realmId, roleId);
		boolean masterAdminRole = isMasterRealm(realmId) && Role.ADMIN_ROLE_NAME.equals(role.name());
		List<UUID> affectedMemberIds = masterAdminRole ? findMemberIds(realmId, group.id()) : List.of();
		this.groupQueryRepository.removeRole(realmId, group.id(), role.id());
		evictForwardAuthRealm(realmId);
		if (masterAdminRole) {
			evictAllSuperAdminCache();
			publishMasterAdminRevoked(realmId, affectedMemberIds);
		}
	}

	public List<Role> findRoles(UUID realmId, UUID groupId) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		Group group = getById(realmId, groupId);
		return this.groupQueryRepository.findRolesByRealmAndGroup(realmId, group.id());
	}

	public RolePage findRolesPage(UUID realmId, UUID groupId, String searchQuery, int page, int pageSize) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		Group group = getById(realmId, groupId);
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();

		long totalItems = this.groupQueryRepository.countRolesByRealmAndGroup(realmId, group.id(), normalizedQuery);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
		List<Role> items = totalItems == 0
				? List.of()
				: this.groupQueryRepository.findRolesPageByRealmAndGroup(
						realmId,
						group.id(),
						normalizedQuery,
						safeSize,
						effectivePage * safeSize
				);
		return new RolePage(items, effectivePage, safeSize, totalItems, totalPages);
	}

	public List<Role> findRoleCandidates(UUID realmId, UUID groupId, String searchQuery, int limit) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		Group group = getById(realmId, groupId);
		int safeLimit = Math.clamp(limit <= 0 ? DEFAULT_CANDIDATE_LIMIT : limit, 1, MAX_CANDIDATE_LIMIT);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();
		return this.groupQueryRepository.findRoleCandidatesByRealmAndGroup(realmId, group.id(), normalizedQuery, safeLimit);
	}

	public Map<UUID, List<String>> findRoleNamesByGroupForRealm(UUID realmId) {
		requireRealmId(realmId);
		return this.groupQueryRepository.findRoleNamesByGroupForRealm(realmId);
	}

	public List<InheritedUserRole> findInheritedRolesByUser(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireId(userId, "User ID");
		List<GroupQueryRepository.InheritedRoleGroupRow> rows =
				this.groupQueryRepository.findInheritedRoleGroupRowsByRealmAndUser(realmId, userId);
		if (rows.isEmpty()) {
			return List.of();
		}
		Map<UUID, Role> rolesById = new LinkedHashMap<>();
		Map<UUID, TreeSet<String>> groupNamesByRoleId = new LinkedHashMap<>();
		for (GroupQueryRepository.InheritedRoleGroupRow row : rows) {
			Role role = row.role();
			rolesById.putIfAbsent(role.id(), role);
			groupNamesByRoleId.computeIfAbsent(role.id(), ignored -> new TreeSet<>()).add(row.groupName());
		}

		List<InheritedUserRole> inherited = new ArrayList<>(groupNamesByRoleId.size());
		for (Map.Entry<UUID, TreeSet<String>> entry : groupNamesByRoleId.entrySet()) {
			Role role = rolesById.get(entry.getKey());
			if (role != null) {
				inherited.add(new InheritedUserRole(role, List.copyOf(entry.getValue())));
			}
		}
		inherited.sort(Comparator.comparing(item -> item.role().name()));
		return List.copyOf(inherited);
	}

	public List<Role> findEffectiveRolesByUser(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireId(userId, "User ID");
		Map<UUID, Role> mergedById = new LinkedHashMap<>();
		for (Role directRole : this.roleService.findRolesByUser(realmId, userId)) {
			mergedById.put(directRole.id(), directRole);
		}
		for (InheritedUserRole inheritedRole : findInheritedRolesByUser(realmId, userId)) {
			mergedById.putIfAbsent(inheritedRole.role().id(), inheritedRole.role());
		}
		return mergedById.values().stream()
				.sorted(Comparator.comparing(Role::name))
				.toList();
	}

	public List<String> findEffectiveRoleNamesByUser(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireId(userId, "User ID");
		return this.groupQueryRepository.findEffectiveRoleNamesByRealmAndUser(realmId, userId);
	}

	private boolean isMasterRealm(UUID realmId) {
		return this.realmService.findById(realmId)
				.map(Realm::isMaster)
				.orElse(false);
	}

	private boolean isMasterAdminGroup(UUID realmId, UUID groupId) {
		if (this.groupQueryRepository == null || !isMasterRealm(realmId)) {
			return false;
		}
		return this.groupQueryRepository.findRolesByRealmAndGroup(realmId, groupId).stream()
				.anyMatch(role -> Role.ADMIN_ROLE_NAME.equals(role.name()));
	}

	private List<UUID> findMemberIds(UUID realmId, UUID groupId) {
		if (this.groupQueryRepository == null) {
			return List.of();
		}
		return this.groupQueryRepository.findMembersByRealmAndGroup(realmId, groupId).stream()
				.map(User::id)
				.toList();
	}

	private void publishMasterAdminRevoked(UUID realmId, List<UUID> userIds) {
		if (this.eventPublisher != null && userIds != null && !userIds.isEmpty()) {
			this.eventPublisher.publishEvent(new MasterAdminRoleRevokedEvent(realmId, userIds));
		}
	}

	private void evictSuperAdminCacheForUser(UUID userId) {
		this.cacheInvalidationService.publishAndInvalidateLocal(
				CacheInvalidationService.CACHE_SUPER_ADMIN,
				userId.toString()
		);
	}

	private void evictAllSuperAdminCache() {
		this.cacheInvalidationService.publishAndInvalidateLocal(
				CacheInvalidationService.CACHE_SUPER_ADMIN,
				CacheInvalidationPayload.WILDCARD
		);
	}

	private void evictForwardAuthUser(UUID realmId, UUID userId) {
		this.cacheInvalidationService.publishAndInvalidateLocal(
				CacheInvalidationService.CACHE_FORWARD_AUTH_USER,
				realmId + "/" + userId
		);
	}

	private void evictForwardAuthRealm(UUID realmId) {
		this.cacheInvalidationService.publishAndInvalidateLocal(
				CacheInvalidationService.CACHE_FORWARD_AUTH_USER,
				realmId.toString()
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

	private boolean existsByNameIgnoreCase(UUID realmId, String name, UUID excludeGroupId) {
		if (this.groupQueryRepository != null) {
			return this.groupQueryRepository.existsByRealmIdAndNameIgnoreCase(realmId, name, excludeGroupId);
		}
		return this.groupRepository.existsByRealmIdAndName(realmId, name);
	}

	private boolean existsByScimExternalId(UUID realmId, String scimExternalId, UUID excludeGroupId) {
		if (this.groupQueryRepository != null) {
			return this.groupQueryRepository.existsByRealmIdAndScimExternalId(realmId, scimExternalId, excludeGroupId);
		}
		return this.groupRepository.existsByRealmIdAndScimExternalId(realmId, scimExternalId);
	}

	private static String normalizeScimGroupName(String name) {
		if (name == null || name.isBlank()) {
			throw new IllegalArgumentException("displayName must not be blank");
		}
		String trimmed = name.trim();
		if (trimmed.length() > MAX_SCIM_GROUP_NAME_LENGTH) {
			throw new IllegalArgumentException(
					"displayName must not exceed " + MAX_SCIM_GROUP_NAME_LENGTH + " characters");
		}
		for (int i = 0; i < trimmed.length(); i++) {
			char c = trimmed.charAt(i);
			if (c < 0x20 || c == 0x7F) {
				throw new IllegalArgumentException("displayName must not contain control characters");
			}
		}
		return trimmed;
	}

	private static String normalizeScimExternalId(String externalId) {
		if (externalId == null || externalId.isBlank()) {
			return null;
		}
		String trimmed = externalId.trim();
		if (trimmed.length() > MAX_SCIM_EXTERNAL_ID_LENGTH) {
			throw new IllegalArgumentException(
					"externalId must not exceed " + MAX_SCIM_EXTERNAL_ID_LENGTH + " characters");
		}
		for (int i = 0; i < trimmed.length(); i++) {
			char c = trimmed.charAt(i);
			if (c < 0x20 || c == 0x7F) {
				throw new IllegalArgumentException("externalId must not contain control characters");
			}
		}
		return trimmed;
	}

	private static String normalizeName(String name) {
		if (name == null || name.isBlank()) {
			throw new IllegalArgumentException("Group name must not be blank");
		}
		String trimmed = name.trim();
		if (trimmed.length() > MAX_NAME_LENGTH || !GROUP_NAME_PATTERN.matcher(trimmed).matches()) {
			throw new IllegalArgumentException(
					"Group name must be 1 to 64 characters and contain only letters, digits, dots, underscores, colons, or hyphens");
		}
		return trimmed;
	}

	private static String normalizeDescription(String description) {
		if (description == null || description.isBlank()) {
			return null;
		}
		String trimmed = description.trim();
		if (trimmed.length() > MAX_DESCRIPTION_LENGTH) {
			throw new IllegalArgumentException("Group description must not exceed " + MAX_DESCRIPTION_LENGTH + " characters");
		}
		return trimmed;
	}

}
