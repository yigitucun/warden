package com.yigitucun.warden.admin.web;

import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.permission.application.PermissionAlreadyExistsException;
import com.yigitucun.warden.permission.application.PermissionNotFoundException;
import com.yigitucun.warden.permission.application.PermissionService;
import com.yigitucun.warden.permission.application.PermissionSummaryPage;
import com.yigitucun.warden.permission.domain.Permission;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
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
@RequestMapping("/admin/realms/{realm}/permissions")
public class AdminPermissionController {

	private static final String HX_REQUEST_HEADER = "HX-Request";

	private final RealmService realmService;
	private final PermissionService permissionService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminPermissionController(
			RealmService realmService,
			PermissionService permissionService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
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
		populateListModel(model, realm, authentication, csrfToken, query, page, size, null, null, "", "", false);
		return "pages/admin/permissions/list";
	}

	@PostMapping
	public String create(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "name", defaultValue = "") String name,
			@RequestParam(name = "description", defaultValue = "") String description,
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
		Realm realm = getRealmOrNotFound(realmName);
		String trimmedName = name.trim();
		String trimmedDescription = description.trim();
		try {
			Permission created = this.permissionService.create(realm.id(), trimmedName, trimmedDescription);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.PERMISSION_CREATED,
					"PERMISSION",
					created.id().toString(),
					request,
					created.name()
			);
			String statusMessage = this.localizer.text("admin.permissions.status.created", created.name());
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				populateListModel(model, realm, authentication, csrfToken, query, page, size, statusMessage, null, "", "", false);
				return "pages/admin/permissions/permissionsSection";
			}
			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/permissions";
		}
		catch (PermissionAlreadyExistsException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.localizer.text("admin.permissions.error.alreadyExists", trimmedName.toLowerCase(Locale.ROOT));
			populateListModel(model, realm, authentication, csrfToken, query, page, size, null, errorMessage, trimmedName, trimmedDescription, true);
			return isHtmxRequest(hxRequest) ? "pages/admin/permissions/permissionsSection" : "pages/admin/permissions/list";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveValidationError(trimmedName, ex);
			populateListModel(model, realm, authentication, csrfToken, query, page, size, null, errorMessage, trimmedName, trimmedDescription, true);
			return isHtmxRequest(hxRequest) ? "pages/admin/permissions/permissionsSection" : "pages/admin/permissions/list";
		}
	}

	@PostMapping("/{id}")
	public String update(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID permissionId,
			@RequestParam(name = "description", defaultValue = "") String description,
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
		Realm realm = getRealmOrNotFound(realmName);
		Permission existing = this.permissionService.findById(realm.id(), permissionId)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Permission not found: " + permissionId));
		try {
			Permission updated = this.permissionService.updateDescription(realm.id(), existing.id(), description);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.PERMISSION_UPDATED,
					"PERMISSION",
					updated.id().toString(),
					request,
					updated.name()
			);
			String statusMessage = this.localizer.text("admin.permissions.status.updated", updated.name());
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				populateListModel(model, realm, authentication, csrfToken, query, page, size, statusMessage, null, "", "", false);
				return "pages/admin/permissions/permissionsSection";
			}
			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/permissions";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.localizer.text("admin.permissions.error.descriptionTooLong");
			populateListModel(model, realm, authentication, csrfToken, query, page, size, null, errorMessage, "", "", false);
			return isHtmxRequest(hxRequest) ? "pages/admin/permissions/permissionsSection" : "pages/admin/permissions/list";
		}
	}

	@DeleteMapping("/{id}")
	public String delete(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID permissionId,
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
		return performDelete(realmName, permissionId, query, page, size, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	@PostMapping("/{id}/delete")
	public String deleteViaPost(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID permissionId,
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
		return performDelete(realmName, permissionId, query, page, size, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	private String performDelete(
			String realmName,
			UUID permissionId,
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
		Permission existing = this.permissionService.findById(realm.id(), permissionId)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Permission not found: " + permissionId));
		try {
			this.permissionService.delete(realm.id(), existing.id());
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.PERMISSION_DELETED,
					"PERMISSION",
					existing.id().toString(),
					request,
					existing.name()
			);
			String statusMessage = this.localizer.text("admin.permissions.status.deleted", existing.name());
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				populateListModel(model, realm, authentication, csrfToken, query, page, size, statusMessage, null, "", "", false);
				return "pages/admin/permissions/permissionsSection";
			}
			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/permissions";
		}
		catch (PermissionNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Permission not found: " + permissionId, ex);
		}
	}

	private void populateListModel(
			Model model,
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			String query,
			int page,
			int size,
			String statusMessage,
			String errorMessage,
			String formName,
			String formDescription,
			boolean openCreateModal
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("permissions", realm.name(), authentication, csrfToken);
		String trimmedQuery = query != null ? query.trim() : "";
		PermissionSummaryPage permissionPage = this.permissionService.findSummariesPageByRealm(
				realm.id(), trimmedQuery, page, size);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("permissionPage", permissionPage);
		model.addAttribute("searchQuery", trimmedQuery);
		model.addAttribute("formName", formName);
		model.addAttribute("formDescription", formDescription);
		model.addAttribute("openCreateModal", openCreateModal);
		if (statusMessage != null || !model.containsAttribute("statusMessage")) {
			model.addAttribute("statusMessage", statusMessage);
		}
		if (errorMessage != null || !model.containsAttribute("errorMessage")) {
			model.addAttribute("errorMessage", errorMessage);
		}
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private String resolveValidationError(String trimmedName, IllegalArgumentException ex) {
		if (trimmedName.isEmpty()) {
			return this.localizer.text("admin.permissions.error.nameRequired");
		}
		String message = ex.getMessage() != null ? ex.getMessage().toLowerCase(Locale.ROOT) : "";
		if (message.contains("description")) {
			return this.localizer.text("admin.permissions.error.descriptionTooLong");
		}
		return this.localizer.text("admin.permissions.error.nameInvalid");
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
