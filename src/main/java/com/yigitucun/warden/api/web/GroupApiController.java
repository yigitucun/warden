package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.api.web.dto.RealmResourceApiDtos.CreateGroupRequest;
import com.yigitucun.warden.api.web.dto.RealmResourceApiDtos.GroupResponse;
import com.yigitucun.warden.api.web.dto.RealmResourceApiDtos.PatchGroupRequest;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.group.application.GroupNotFoundException;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleNotFoundException;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.UriUtils;

import static java.nio.charset.StandardCharsets.UTF_8;

@RestController
@RequestMapping(path = "/api/v1/realms/{realm}/groups", produces = MediaType.APPLICATION_JSON_VALUE)
public class GroupApiController {

	private final RealmService realmService;
	private final GroupService groupService;
	private final RoleService roleService;
	private final AdminApiAuditHelper auditHelper;

	public GroupApiController(
			RealmService realmService,
			GroupService groupService,
			RoleService roleService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.groupService = groupService;
		this.roleService = roleService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public List<GroupResponse> list(@PathVariable("realm") String realmSlug) {
		Realm realm = this.realmService.getByName(realmSlug);
		List<Group> groups = this.groupService.findAllByRealm(realm.id());
		if (groups.isEmpty()) {
			return List.of();
		}
		Map<UUID, List<String>> roleNamesByGroup = this.groupService.findRoleNamesByGroupForRealm(realm.id());
		return groups.stream()
				.map(group -> GroupResponse.from(group, roleNamesByGroup.getOrDefault(group.id(), List.of())))
				.toList();
	}

	@PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	@Transactional
	public ResponseEntity<GroupResponse> create(
			@PathVariable("realm") String realmSlug,
			@RequestBody CreateGroupRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		Group created = this.groupService.create(realm.id(), body.name(), body.description());
		if (body.roles() != null) {
			for (String roleName : body.roles()) {
				Role role = getRoleByNameOrNotFound(realm, roleName);
				this.groupService.addRole(realm.id(), created.id(), role.id());
			}
		}
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.GROUP_CREATED,
				"GROUP",
				created.id().toString(),
				request,
				created.name()
		);
		URI location = URI.create("/api/v1/realms/" + realm.name() + "/groups/" + UriUtils.encodePathSegment(created.name(), UTF_8));
		return ResponseEntity.created(location).body(toGroupResponse(realm, created));
	}

	@GetMapping("/{groupName}")
	public GroupResponse get(
			@PathVariable("realm") String realmSlug,
			@PathVariable("groupName") String groupName
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Group group = getGroupByNameOrNotFound(realm, groupName);
		return toGroupResponse(realm, group);
	}

	@PatchMapping(path = "/{groupName}", consumes = MediaType.APPLICATION_JSON_VALUE)
	public GroupResponse patch(
			@PathVariable("realm") String realmSlug,
			@PathVariable("groupName") String groupName,
			@RequestBody PatchGroupRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		Group existing = getGroupByNameOrNotFound(realm, groupName);
		String targetName = body.name() != null ? body.name() : existing.name();
		String targetDescription = body.description() != null ? body.description() : existing.description();
		Group updated = this.groupService.update(realm.id(), existing.id(), targetName, targetDescription);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.GROUP_UPDATED,
				"GROUP",
				updated.id().toString(),
				request,
				updated.name()
		);
		return toGroupResponse(realm, updated);
	}

	@DeleteMapping("/{groupName}")
	public ResponseEntity<Void> delete(
			@PathVariable("realm") String realmSlug,
			@PathVariable("groupName") String groupName,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Group existing = getGroupByNameOrNotFound(realm, groupName);
		this.groupService.delete(realm.id(), existing.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.GROUP_DELETED,
				"GROUP",
				existing.id().toString(),
				request,
				existing.name()
		);
		return ResponseEntity.noContent().build();
	}

	@PutMapping("/{groupName}/roles/{roleName}")
	public GroupResponse assignRole(
			@PathVariable("realm") String realmSlug,
			@PathVariable("groupName") String groupName,
			@PathVariable("roleName") String roleName,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Group group = getGroupByNameOrNotFound(realm, groupName);
		Role role = getRoleByNameOrNotFound(realm, roleName);
		this.groupService.addRole(realm.id(), group.id(), role.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.GROUP_ROLE_ASSIGNED,
				"GROUP",
				group.id().toString(),
				request,
				"group=" + group.name() + ", role=" + role.name()
		);
		return toGroupResponse(realm, group);
	}

	@DeleteMapping("/{groupName}/roles/{roleName}")
	public ResponseEntity<Void> revokeRole(
			@PathVariable("realm") String realmSlug,
			@PathVariable("groupName") String groupName,
			@PathVariable("roleName") String roleName,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Group group = getGroupByNameOrNotFound(realm, groupName);
		Role role = getRoleByNameOrNotFound(realm, roleName);
		this.groupService.removeRole(realm.id(), group.id(), role.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.GROUP_ROLE_REVOKED,
				"GROUP",
				group.id().toString(),
				request,
				"group=" + group.name() + ", role=" + role.name()
		);
		return ResponseEntity.noContent().build();
	}

	private GroupResponse toGroupResponse(Realm realm, Group group) {
		List<String> roleNames = this.groupService.findRoles(realm.id(), group.id()).stream()
				.map(Role::name)
				.toList();
		return GroupResponse.from(group, roleNames);
	}

	private Group getGroupByNameOrNotFound(Realm realm, String groupName) {
		return this.groupService.findByName(realm.id(), groupName)
				.orElseThrow(() -> new GroupNotFoundException("Group not found: " + groupName));
	}

	private Role getRoleByNameOrNotFound(Realm realm, String roleName) {
		return this.roleService.findByName(realm.id(), roleName)
				.orElseThrow(() -> new RoleNotFoundException("Role not found: " + roleName));
	}

}
