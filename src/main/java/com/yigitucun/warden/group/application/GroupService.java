package com.yigitucun.warden.group.application;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.group.infrastructure.GroupQueryRepository;
import com.yigitucun.warden.group.infrastructure.GroupRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class GroupService {

	private static final int MAX_NAME_LENGTH = 64;
	private static final int MAX_DESCRIPTION_LENGTH = 255;
	private static final Pattern GROUP_NAME_PATTERN = Pattern.compile("^[a-zA-Z0-9][a-zA-Z0-9._:-]*$");

	private final GroupRepository groupRepository;
	private final GroupQueryRepository groupQueryRepository;
	private final RealmService realmService;
	private final UserService userService;
	private final RoleService roleService;
	private final Clock clock;

	@Autowired
	public GroupService(
			GroupRepository groupRepository,
			GroupQueryRepository groupQueryRepository,
			RealmService realmService,
			UserService userService,
			RoleService roleService
	) {
		this(groupRepository, groupQueryRepository, realmService, userService, roleService, Clock.systemUTC());
	}

	GroupService(
			GroupRepository groupRepository,
			GroupQueryRepository groupQueryRepository,
			RealmService realmService,
			UserService userService,
			RoleService roleService,
			Clock clock
	) {
		this.groupRepository = groupRepository;
		this.groupQueryRepository = groupQueryRepository;
		this.realmService = realmService;
		this.userService = userService;
		this.roleService = roleService;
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
			return this.groupRepository.save(existing.withDetails(normalizedName, normalizedDescription, now()));
		}
		catch (DuplicateKeyException ex) {
			throw new GroupAlreadyExistsException("Group already exists with name: " + normalizedName, ex);
		}
	}

	@Transactional
	public void delete(UUID realmId, UUID groupId) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		Group existing = getById(realmId, groupId);
		this.groupRepository.deleteByRealmIdAndId(realmId, existing.id());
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

	@Transactional
	public void addMember(UUID realmId, UUID groupId, UUID userId) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		requireId(userId, "User ID");
		Group group = getById(realmId, groupId);
		User user = this.userService.getById(realmId, userId);
		this.groupQueryRepository.addMember(realmId, group.id(), user.id());
	}

	@Transactional
	public void removeMember(UUID realmId, UUID groupId, UUID userId) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		requireId(userId, "User ID");
		Group group = getById(realmId, groupId);
		User user = this.userService.getById(realmId, userId);
		this.groupQueryRepository.removeMember(realmId, group.id(), user.id());
	}

	public List<User> findMembers(UUID realmId, UUID groupId) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		Group group = getById(realmId, groupId);
		List<UUID> memberIds = this.groupQueryRepository.findMemberIdsByRealmAndGroup(realmId, group.id());
		if (memberIds.isEmpty()) {
			return List.of();
		}
		return this.userService.findByIds(realmId, memberIds).stream()
				.sorted(Comparator.comparing(User::username))
				.toList();
	}

	public List<Group> findGroupsByUser(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireId(userId, "User ID");
		return this.groupQueryRepository.findGroupsByRealmAndUser(realmId, userId);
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
	}

	@Transactional
	public void removeRole(UUID realmId, UUID groupId, UUID roleId) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		requireId(roleId, "Role ID");
		Group group = getById(realmId, groupId);
		Role role = this.roleService.getById(realmId, roleId);
		this.groupQueryRepository.removeRole(realmId, group.id(), role.id());
	}

	public List<Role> findRoles(UUID realmId, UUID groupId) {
		requireRealmId(realmId);
		requireId(groupId, "Group ID");
		Group group = getById(realmId, groupId);
		Set<UUID> roleIds = new LinkedHashSet<>(this.groupQueryRepository.findRoleIdsByRealmAndGroup(realmId, group.id()));
		if (roleIds.isEmpty()) {
			return List.of();
		}
		return this.roleService.findAllByRealm(realmId).stream()
				.filter(role -> roleIds.contains(role.id()))
				.sorted(Comparator.comparing(Role::name))
				.toList();
	}

	public List<InheritedUserRole> findInheritedRolesByUser(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireId(userId, "User ID");
		List<GroupQueryRepository.InheritedRoleGroupRow> rows =
				this.groupQueryRepository.findInheritedRoleGroupRowsByRealmAndUser(realmId, userId);
		if (rows.isEmpty()) {
			return List.of();
		}
		Map<UUID, TreeSet<String>> groupNamesByRoleId = new LinkedHashMap<>();
		for (GroupQueryRepository.InheritedRoleGroupRow row : rows) {
			groupNamesByRoleId.computeIfAbsent(row.roleId(), ignored -> new TreeSet<>()).add(row.groupName());
		}
		Map<UUID, Role> realmRolesById = this.roleService.findAllByRealm(realmId).stream()
				.collect(Collectors.toMap(Role::id, role -> role));

		List<InheritedUserRole> inherited = new ArrayList<>(groupNamesByRoleId.size());
		for (Map.Entry<UUID, TreeSet<String>> entry : groupNamesByRoleId.entrySet()) {
			Role role = realmRolesById.get(entry.getKey());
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
		return findEffectiveRolesByUser(realmId, userId).stream()
				.map(Role::name)
				.distinct()
				.sorted()
				.toList();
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
