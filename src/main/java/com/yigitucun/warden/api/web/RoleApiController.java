package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.List;

import com.yigitucun.warden.api.web.dto.RealmResourceApiDtos.CreateRoleRequest;
import com.yigitucun.warden.api.web.dto.RealmResourceApiDtos.PatchRoleRequest;
import com.yigitucun.warden.api.web.dto.RealmResourceApiDtos.RoleResponse;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleNotFoundException;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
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
	private final AdminApiAuditHelper auditHelper;

	public RoleApiController(
			RealmService realmService,
			RoleService roleService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.roleService = roleService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public List<RoleResponse> list(@PathVariable("realm") String realmSlug) {
		Realm realm = this.realmService.getByName(realmSlug);
		return this.roleService.findAllByRealm(realm.id()).stream()
				.map(RoleResponse::from)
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
		return ResponseEntity.created(location).body(RoleResponse.from(created));
	}

	@GetMapping("/{roleName}")
	public RoleResponse get(
			@PathVariable("realm") String realmSlug,
			@PathVariable("roleName") String roleName
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Role role = getRoleByNameOrNotFound(realm, roleName);
		return RoleResponse.from(role);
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
		Role existing = getRoleByNameOrNotFound(realm, roleName);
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
		return RoleResponse.from(updated);
	}

	@DeleteMapping("/{roleName}")
	public ResponseEntity<Void> delete(
			@PathVariable("realm") String realmSlug,
			@PathVariable("roleName") String roleName,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Role existing = getRoleByNameOrNotFound(realm, roleName);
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

	private Role getRoleByNameOrNotFound(Realm realm, String roleName) {
		return this.roleService.findByName(realm.id(), roleName)
				.orElseThrow(() -> new RoleNotFoundException("Role not found: " + roleName));
	}

}
