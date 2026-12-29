package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.api.web.dto.PermissionApiDtos.CreatePermissionRequest;
import com.yigitucun.warden.api.web.dto.PermissionApiDtos.PermissionResponse;
import com.yigitucun.warden.api.web.dto.PermissionApiDtos.UpdatePermissionRequest;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.permission.application.PermissionService;
import com.yigitucun.warden.permission.domain.Permission;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.UriUtils;

import static java.nio.charset.StandardCharsets.UTF_8;

@RestController
@RequestMapping(path = "/api/v1/realms/{realm}/permissions", produces = MediaType.APPLICATION_JSON_VALUE)
public class PermissionApiController {

	private final RealmService realmService;
	private final PermissionService permissionService;
	private final AdminApiAuditHelper auditHelper;

	public PermissionApiController(
			RealmService realmService,
			PermissionService permissionService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.permissionService = permissionService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public List<PermissionResponse> list(
			@PathVariable("realm") String realmSlug,
			@RequestParam(name = "q", required = false) String query
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		return this.permissionService.findSummariesByRealm(realm.id(), query).stream()
				.map(PermissionResponse::from)
				.toList();
	}

	@PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<PermissionResponse> create(
			@PathVariable("realm") String realmSlug,
			@RequestBody CreatePermissionRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		Permission created = this.permissionService.create(realm.id(), body.name(), body.description());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.PERMISSION_CREATED,
				"PERMISSION",
				created.id().toString(),
				request,
				created.name()
		);
		URI location = URI.create("/api/v1/realms/" + realm.name() + "/permissions/"
				+ UriUtils.encodePathSegment(created.id().toString(), UTF_8));
		return ResponseEntity.created(location).body(PermissionResponse.from(created, 0));
	}

	@GetMapping("/{permissionRef}")
	public PermissionResponse get(
			@PathVariable("realm") String realmSlug,
			@PathVariable("permissionRef") String permissionRef
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Permission permission = resolvePermission(realm, permissionRef);
		long roleCount = this.permissionService.countRolesWithPermission(realm.id(), permission.id());
		return PermissionResponse.from(permission, roleCount);
	}

	@PutMapping(path = "/{permissionRef}", consumes = MediaType.APPLICATION_JSON_VALUE)
	public PermissionResponse put(
			@PathVariable("realm") String realmSlug,
			@PathVariable("permissionRef") String permissionRef,
			@RequestBody UpdatePermissionRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		return performUpdate(realmSlug, permissionRef, body, authentication, request);
	}

	@PatchMapping(path = "/{permissionRef}", consumes = MediaType.APPLICATION_JSON_VALUE)
	public PermissionResponse patch(
			@PathVariable("realm") String realmSlug,
			@PathVariable("permissionRef") String permissionRef,
			@RequestBody UpdatePermissionRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		return performUpdate(realmSlug, permissionRef, body, authentication, request);
	}

	@DeleteMapping("/{permissionRef}")
	public ResponseEntity<Void> delete(
			@PathVariable("realm") String realmSlug,
			@PathVariable("permissionRef") String permissionRef,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Permission existing = resolvePermission(realm, permissionRef);
		this.permissionService.delete(realm.id(), existing.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.PERMISSION_DELETED,
				"PERMISSION",
				existing.id().toString(),
				request,
				existing.name()
		);
		return ResponseEntity.noContent().build();
	}

	private PermissionResponse performUpdate(
			String realmSlug,
			String permissionRef,
			UpdatePermissionRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		Permission existing = resolvePermission(realm, permissionRef);
		Permission updated = this.permissionService.updateDescription(realm.id(), existing.id(), body.description());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.PERMISSION_UPDATED,
				"PERMISSION",
				updated.id().toString(),
				request,
				updated.name()
		);
		long roleCount = this.permissionService.countRolesWithPermission(realm.id(), updated.id());
		return PermissionResponse.from(updated, roleCount);
	}

	static Permission resolvePermission(PermissionService permissionService, Realm realm, String ref) {
		if (ref == null || ref.isBlank()) {
			throw new IllegalArgumentException("Permission identifier must not be blank");
		}
		try {
			UUID permissionId = UUID.fromString(ref.trim());
			return permissionService.getById(realm.id(), permissionId);
		}
		catch (IllegalArgumentException ignored) {
			return permissionService.getByName(realm.id(), ref);
		}
	}

	private Permission resolvePermission(Realm realm, String permissionRef) {
		return resolvePermission(this.permissionService, realm, permissionRef);
	}

}
