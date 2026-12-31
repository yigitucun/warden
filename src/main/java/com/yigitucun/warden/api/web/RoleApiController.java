package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.api.web.dto.PermissionApiDtos.AssignPermissionsRequest;
import com.yigitucun.warden.api.web.dto.PermissionApiDtos.PermissionResponse;
import com.yigitucun.warden.api.web.dto.RealmResourceApiDtos.CreateRoleRequest;
import com.yigitucun.warden.api.web.dto.RealmResourceApiDtos.PatchRoleRequest;
import com.yigitucun.warden.api.web.dto.RealmResourceApiDtos.RoleResponse;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.permission.application.PermissionService;
import com.yigitucun.warden.permission.domain.Permission;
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
@RequestMapping(path = "/api/v1/realms/{realm}/roles", produces = MediaType.APPLICATION_JSON_VALUE)
public class RoleApiController {

	private final RealmService realmService;
	private final RoleService roleService;
	private final PermissionService permissionService;
	private final AdminApiAuditHelper auditHelper;

	public RoleApiController(
			RealmService realmService,
			RoleService roleService,
			PermissionService permissionService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.roleService = roleService;
		this.permissionService = permissionService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public List<RoleResponse> list(@PathVariable("realm") String realmSlug) {
		Realm realm = this.realmService.getByName(realmSlug);
		List<Role> roles = this.roleService.findAllByRealm(realm.id());
		if (roles.isEmpty()) {
			return List.of();
		}
		Map<UUID, List<String>> permissionsByRole = this.permissionService.findPermissionNamesByRoleForRealm(realm.id());
		return roles.stream()
				.map(role -> RoleResponse.from(role, permissionsByRole.getOrDefault(role.id(), List.of())))
				.toList();
	}

	@PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<RoleResponse> create(
			@PathVariable("realm") String realmSlug,
			@RequestBody CreateRoleRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		Role created = this.roleService.create(realm.id(), body.name(), body.description());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ROLE_CREATED,
				"ROLE",
				created.id().toString(),
				request,
				created.name()
		);
		URI location = URI.create("/api/v1/realms/" + realm.name() + "/roles/" + UriUtils.encodePathSegment(created.name(), UTF_8));
		return ResponseEntity.created(location).body(RoleResponse.from(created, List.of()));
	}

	@GetMapping("/{roleName}")
	public RoleResponse get(
			@PathVariable("realm") String realmSlug,
			@PathVariable("roleName") String roleName
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Role role = resolveRole(realm, roleName);
		return RoleResponse.from(role, this.permissionService.findPermissionNamesByRole(realm.id(), role.id()));
	}

	@PatchMapping(path = "/{roleName}", consumes = MediaType.APPLICATION_JSON_VALUE)
	public RoleResponse patch(
			@PathVariable("realm") String realmSlug,
			@PathVariable("roleName") String roleName,
			@RequestBody PatchRoleRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		Role existing = resolveRole(realm, roleName);
		Role updated = this.roleService.updateDescription(realm.id(), existing.id(), body.description());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ROLE_UPDATED,
				"ROLE",
				updated.id().toString(),
				request,
				updated.name()
		);
		return RoleResponse.from(updated, this.permissionService.findPermissionNamesByRole(realm.id(), updated.id()));
	}

	@DeleteMapping("/{roleName}")
	public ResponseEntity<Void> delete(
			@PathVariable("realm") String realmSlug,
			@PathVariable("roleName") String roleName,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Role existing = resolveRole(realm, roleName);
		this.roleService.delete(realm.id(), existing.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ROLE_DELETED,
				"ROLE",
				existing.id().toString(),
				request,
				existing.name()
		);
		return ResponseEntity.noContent().build();
	}

	@GetMapping("/{roleRef}/permissions")
	public List<PermissionResponse> listPermissions(
			@PathVariable("realm") String realmSlug,
			@PathVariable("roleRef") String roleRef
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Role role = resolveRole(realm, roleRef);
		List<Permission> permissions = this.permissionService.findPermissionsByRole(realm.id(), role.id());
		if (permissions.isEmpty()) {
			return List.of();
		}
		List<UUID> permissionIds = permissions.stream().map(Permission::id).toList();
		Map<UUID, Long> roleCountsByPermissionId =
				this.permissionService.countRolesWithPermissions(realm.id(), permissionIds);
		return permissions.stream()
				.map(permission -> PermissionResponse.from(
						permission,
						roleCountsByPermissionId.getOrDefault(permission.id(), 0L)
				))
				.toList();
	}

	@PostMapping(path = "/{roleRef}/permissions", consumes = MediaType.APPLICATION_JSON_VALUE)
	@Transactional
	public RoleResponse assignPermissions(
			@PathVariable("realm") String realmSlug,
			@PathVariable("roleRef") String roleRef,
			@RequestBody AssignPermissionsRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null || body.permissions() == null || body.permissions().isEmpty()) {
			throw new IllegalArgumentException("At least one permission must be specified");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		Role role = resolveRole(realm, roleRef);
		List<UUID> permissionIds = body.permissions().stream()
				.map(ref -> PermissionApiController.resolvePermission(this.permissionService, realm, ref).id())
				.toList();
		List<Permission> added = this.permissionService.assignPermissionsToRole(realm.id(), role.id(), permissionIds);
		for (Permission permission : added) {
			this.auditHelper.record(
					realm.id(),
					authentication,
					AuditAction.ROLE_PERMISSION_ASSIGNED,
					"ROLE",
					role.id().toString(),
					request,
					"role=" + role.name() + ", permission=" + permission.name()
			);
		}
		return RoleResponse.from(role, this.permissionService.findPermissionNamesByRole(realm.id(), role.id()));
	}

	@PutMapping("/{roleRef}/permissions/{permissionRef}")
	public RoleResponse assignPermission(
			@PathVariable("realm") String realmSlug,
			@PathVariable("roleRef") String roleRef,
			@PathVariable("permissionRef") String permissionRef,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Role role = resolveRole(realm, roleRef);
		Permission permission = PermissionApiController.resolvePermission(this.permissionService, realm, permissionRef);
		if (this.permissionService.assignPermissionToRole(realm.id(), role.id(), permission.id())) {
			this.auditHelper.record(
					realm.id(),
					authentication,
					AuditAction.ROLE_PERMISSION_ASSIGNED,
					"ROLE",
					role.id().toString(),
					request,
					"role=" + role.name() + ", permission=" + permission.name()
			);
		}
		return RoleResponse.from(role, this.permissionService.findPermissionNamesByRole(realm.id(), role.id()));
	}

	@DeleteMapping("/{roleRef}/permissions/{permissionRef}")
	public ResponseEntity<Void> revokePermission(
			@PathVariable("realm") String realmSlug,
			@PathVariable("roleRef") String roleRef,
			@PathVariable("permissionRef") String permissionRef,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Role role = resolveRole(realm, roleRef);
		Permission permission = PermissionApiController.resolvePermission(this.permissionService, realm, permissionRef);
		if (this.permissionService.revokePermissionFromRole(realm.id(), role.id(), permission.id())) {
			this.auditHelper.record(
					realm.id(),
					authentication,
					AuditAction.ROLE_PERMISSION_REVOKED,
					"ROLE",
					role.id().toString(),
					request,
					"role=" + role.name() + ", permission=" + permission.name()
			);
		}
		return ResponseEntity.noContent().build();
	}

	private Role resolveRole(Realm realm, String roleRef) {
		UUID parsed = tryParseUuid(roleRef);
		if (parsed != null) {
			return this.roleService.findById(realm.id(), parsed)
					.orElseThrow(() -> new RoleNotFoundException("Role not found: " + roleRef));
		}
		return this.roleService.findByName(realm.id(), roleRef)
				.orElseThrow(() -> new RoleNotFoundException("Role not found: " + roleRef));
	}

	private static UUID tryParseUuid(String raw) {
		if (raw == null || raw.isBlank()) {
			return null;
		}
		try {
			return UUID.fromString(raw.trim());
		}
		catch (IllegalArgumentException ignored) {
			return null;
		}
	}

}
