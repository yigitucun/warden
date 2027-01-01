package com.yigitucun.warden.admin.web;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.permission.application.PermissionNotFoundException;
import com.yigitucun.warden.permission.application.PermissionService;
import com.yigitucun.warden.permission.domain.Permission;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleAlreadyExistsException;
import com.yigitucun.warden.role.application.RoleNotFoundException;
import com.yigitucun.warden.role.application.RolePage;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.application.SystemRoleProtectedException;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.web.WardenLocalizer;
import com.yigitucun.warden.web.WardenToastHeaders;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
@RequestMapping("/admin/realms/{realm}/roles")
public class AdminRoleController {

	private static final String HX_REQUEST_HEADER = "HX-Request";
	private static final String HX_REDIRECT_HEADER = "HX-Redirect";

	private final RealmService realmService;
	private final RoleService roleService;
	private final PermissionService permissionService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminRoleController(
			RealmService realmService,
			RoleService roleService,
			PermissionService permissionService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.roleService = roleService;
		this.permissionService = permissionService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	@GetMapping
	public String list(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		AdminLayoutModel layout = this.layoutSupport.createLayout("roles", realm.name(), authentication, csrfToken);
		String trimmedQuery = query.trim();
		RolePage rolePage = this.roleService.findPageByRealm(realm.id(), trimmedQuery, page, size);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("rolePage", rolePage);
		model.addAttribute("searchQuery", trimmedQuery);
		if (!model.containsAttribute("statusMessage")) {
			model.addAttribute("statusMessage", null);
		}
		if (!model.containsAttribute("errorMessage")) {
			model.addAttribute("errorMessage", null);
		}
		return "pages/admin/roles/list";
	}

	@GetMapping("/new")
	public String createForm(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		populateCreateModel(model, realm, authentication, csrfToken, "", "", null);
		return "pages/admin/roles/create";
	}

	@PostMapping
	public String create(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "name", defaultValue = "") String name,
			@RequestParam(name = "description", defaultValue = "") String description,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		String trimmedName = name.trim();
		String trimmedDescription = description.trim();

		try {
			Role created = this.roleService.create(realm.id(), trimmedName, trimmedDescription);
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.ROLE_CREATED, "ROLE", created.id().toString(), request, created.name());
			String redirectTarget = "/admin/realms/" + realm.name() + "/roles";
			if (isHtmxRequest(hxRequest)) {
				response.setHeader(HX_REDIRECT_HEADER, redirectTarget);
				populateCreateModel(model, realm, authentication, csrfToken, "", "", null);
				return "pages/admin/roles/createForm";
			}
			redirectAttributes.addFlashAttribute(
					"statusMessage",
					this.localizer.text("admin.roles.status.created", created.name())
			);
			return "redirect:" + redirectTarget;
		}
		catch (RoleAlreadyExistsException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.localizer.text("admin.roles.error.alreadyExists", trimmedName);
			populateCreateModel(model, realm, authentication, csrfToken, trimmedName, trimmedDescription, errorMessage);
			return isHtmxRequest(hxRequest) ? "pages/admin/roles/createForm" : "pages/admin/roles/create";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveValidationError(trimmedName, ex);
			populateCreateModel(model, realm, authentication, csrfToken, trimmedName, trimmedDescription, errorMessage);
			return isHtmxRequest(hxRequest) ? "pages/admin/roles/createForm" : "pages/admin/roles/create";
		}
	}

	@GetMapping("/{id}")
	public String detail(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID roleId,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Role role = getRoleOrNotFound(realm, roleId);
		AdminLayoutModel layout = this.layoutSupport.createLayout("roles", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("role", role);
		model.addAttribute("isProtected", this.roleService.isProtectedSystemRole(realm, role));
		model.addAttribute("assignedPermissions", this.permissionService.findPermissionsByRole(realm.id(), role.id()));
		if (!model.containsAttribute("statusMessage")) {
			model.addAttribute("statusMessage", null);
		}
		if (!model.containsAttribute("errorMessage")) {
			model.addAttribute("errorMessage", null);
		}
		return "pages/admin/roles/detail";
	}

	@PostMapping("/{id}")
	public String updateDescription(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID roleId,
			@RequestParam(name = "description", defaultValue = "") String description,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Role existing = getRoleOrNotFound(realm, roleId);
		try {
			Role updated = this.roleService.updateDescription(realm.id(), existing.id(), description);
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.ROLE_UPDATED, "ROLE", updated.id().toString(), request, updated.name());
			redirectAttributes.addFlashAttribute(
					"statusMessage",
					this.localizer.text("admin.roles.status.updated", updated.name())
			);
		}
		catch (IllegalArgumentException ex) {
			redirectAttributes.addFlashAttribute(
					"errorMessage",
					this.localizer.text("admin.roles.error.descriptionTooLong")
			);
		}
		return "redirect:/admin/realms/" + realm.name() + "/roles/" + existing.id();
	}

	@GetMapping("/{id}/permissions")
	public String permissions(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID roleId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Role role = getRoleOrNotFound(realm, roleId);
		if (!isHtmxRequest(hxRequest)) {
			return "redirect:/admin/realms/" + realm.name() + "/roles/" + role.id();
		}
		populateRolePermissionsSection(model, realm, role, authentication, csrfToken, null, null);
		return "pages/admin/roles/permissionsSection";
	}

	@GetMapping("/{id}/permissions/candidates")
	public String permissionCandidates(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID roleId,
			@RequestParam(name = "q", defaultValue = "") String query,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Role role = getRoleOrNotFound(realm, roleId);
		AdminLayoutModel layout = this.layoutSupport.createLayout("roles", realm.name(), authentication, csrfToken);
		String trimmedQuery = query.trim();
		List<Permission> candidates = this.permissionService.findRolePermissionCandidates(
				realm.id(), role.id(), trimmedQuery, PermissionService.DEFAULT_CANDIDATE_LIMIT);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("role", role);
		model.addAttribute("candidates", candidates);
		model.addAttribute("candidateQuery", trimmedQuery);
		model.addAttribute("candidateLimit", PermissionService.DEFAULT_CANDIDATE_LIMIT);
		return "pages/admin/roles/permissionCandidates";
	}

	@PostMapping("/{id}/permissions")
	public String assignPermissions(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID roleId,
			@RequestParam(name = "permissionIds", required = false) List<UUID> permissionIds,
			@RequestParam(name = "permissionId", required = false) UUID permissionId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Role role = getRoleOrNotFound(realm, roleId);
		LinkedHashSet<UUID> uniqueIds = new LinkedHashSet<>();
		if (permissionIds != null) {
			for (UUID id : permissionIds) {
				if (id != null) {
					uniqueIds.add(id);
				}
			}
		}
		if (permissionId != null) {
			uniqueIds.add(permissionId);
		}
		if (uniqueIds.isEmpty()) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "At least one permission must be selected");
		}
		try {
			List<Permission> added = this.permissionService.assignPermissionsToRole(realm.id(), role.id(), uniqueIds);
			for (Permission perm : added) {
				this.auditLogService.recordForActor(
						realm.id(),
						authentication,
						AuditAction.ROLE_PERMISSION_ASSIGNED,
						"ROLE",
						role.id().toString(),
						request,
						"role=" + role.name() + ", permission=" + perm.name()
				);
			}
			String statusMessage;
			if (added.size() == 1) {
				statusMessage = this.localizer.text("admin.roles.detail.permissions.assigned", added.getFirst().name());
			}
			else if (added.size() > 1) {
				statusMessage = this.localizer.text("admin.roles.detail.permissions.assignedBulk", added.size());
			}
			else {
				statusMessage = this.localizer.text("admin.roles.detail.permissions.alreadyAssigned");
			}
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				populateRolePermissionsSection(model, realm, role, authentication, csrfToken, statusMessage, null);
				return "pages/admin/roles/permissionsSection";
			}
			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/roles/" + role.id();
		}
		catch (PermissionNotFoundException | RoleNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		catch (IllegalArgumentException ex) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, ex.getMessage(), ex);
		}
	}

	@DeleteMapping("/{id}/permissions/{permissionId}")
	public String revokePermission(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID roleId,
			@PathVariable("permissionId") UUID permissionId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRevokePermission(realmName, roleId, permissionId, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	@PostMapping("/{id}/permissions/{permissionId}/delete")
	public String revokePermissionViaPost(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID roleId,
			@PathVariable("permissionId") UUID permissionId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRevokePermission(realmName, roleId, permissionId, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	private String performRevokePermission(
			String realmName,
			UUID roleId,
			UUID permissionId,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Role role = getRoleOrNotFound(realm, roleId);
		Permission permission = this.permissionService.findById(realm.id(), permissionId)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Permission not found: " + permissionId));
		this.permissionService.revokePermissionFromRole(realm.id(), role.id(), permission.id());
		this.auditLogService.recordForActor(
				realm.id(),
				authentication,
				AuditAction.ROLE_PERMISSION_REVOKED,
				"ROLE",
				role.id().toString(),
				request,
				"role=" + role.name() + ", permission=" + permission.name()
		);
		String statusMessage = this.localizer.text("admin.roles.detail.permissions.removed", permission.name());
		if (isHtmxRequest(hxRequest)) {
			WardenToastHeaders.addSuccess(response, statusMessage);
			populateRolePermissionsSection(model, realm, role, authentication, csrfToken, statusMessage, null);
			return "pages/admin/roles/permissionsSection";
		}
		redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
		return "redirect:/admin/realms/" + realm.name() + "/roles/" + role.id();
	}

	private void populateRolePermissionsSection(
			Model model,
			Realm realm,
			Role role,
			Authentication authentication,
			CsrfToken csrfToken,
			String statusMessage,
			String errorMessage
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("roles", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("role", role);
		model.addAttribute("assignedPermissions", this.permissionService.findPermissionsByRole(realm.id(), role.id()));
		model.addAttribute("permissionsStatusMessage", statusMessage);
		model.addAttribute("permissionsErrorMessage", errorMessage);
	}

	private Role getRoleOrNotFound(Realm realm, UUID roleId) {
		return this.roleService.findById(realm.id(), roleId)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Role not found: " + roleId));
	}

	@DeleteMapping("/{id}")
	public String delete(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID roleId,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performDelete(realmName, roleId, query, page, size, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	@PostMapping("/{id}/delete")
	public String deleteViaPost(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID roleId,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performDelete(realmName, roleId, query, page, size, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	private String performDelete(
			String realmName,
			UUID roleId,
			String query,
			int page,
			int size,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Role existing = this.roleService.findById(realm.id(), roleId)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Role not found: " + roleId));
		String trimmedQuery = query.trim();

		try {
			this.roleService.delete(realm.id(), existing.id());
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.ROLE_DELETED, "ROLE", existing.id().toString(), request, existing.name());
			String statusMessage = this.localizer.text("admin.roles.status.deleted", existing.name());
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("roles", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("rolePage", this.roleService.findPageByRealm(realm.id(), trimmedQuery, page, size));
				model.addAttribute("searchQuery", trimmedQuery);
				model.addAttribute("statusMessage", statusMessage);
				model.addAttribute("errorMessage", null);
				return "pages/admin/roles/rolesSection";
			}
			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/roles";
		}
		catch (RoleNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Role not found: " + roleId, ex);
		}
		catch (SystemRoleProtectedException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.localizer.text("admin.roles.error.systemProtected");
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("roles", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("rolePage", this.roleService.findPageByRealm(realm.id(), trimmedQuery, page, size));
				model.addAttribute("searchQuery", trimmedQuery);
				model.addAttribute("statusMessage", null);
				model.addAttribute("errorMessage", errorMessage);
				return "pages/admin/roles/rolesSection";
			}
			redirectAttributes.addFlashAttribute("errorMessage", errorMessage);
			return "redirect:/admin/realms/" + realm.name() + "/roles";
		}
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private void populateCreateModel(
			Model model,
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			String name,
			String description,
			String errorMessage
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("roles", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("name", name);
		model.addAttribute("description", description);
		model.addAttribute("errorMessage", errorMessage);
	}

	private String resolveValidationError(String trimmedName, IllegalArgumentException ex) {
		if (trimmedName.isEmpty()) {
			return this.localizer.text("admin.roles.error.nameRequired");
		}
		String message = ex.getMessage() != null ? ex.getMessage().toLowerCase(Locale.ROOT) : "";
		if (message.contains("description")) {
			return this.localizer.text("admin.roles.error.descriptionTooLong");
		}
		return this.localizer.text("admin.roles.error.nameInvalid");
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
