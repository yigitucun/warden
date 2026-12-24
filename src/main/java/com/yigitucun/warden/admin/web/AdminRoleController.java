package com.yigitucun.warden.admin.web;

import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleAlreadyExistsException;
import com.yigitucun.warden.role.application.RoleNotFoundException;
import com.yigitucun.warden.role.application.RolePage;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.application.SystemRoleProtectedException;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.web.WardenLocalizer;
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
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminRoleController(
			RealmService realmService,
			RoleService roleService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.roleService = roleService;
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
