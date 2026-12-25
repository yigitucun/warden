package com.yigitucun.warden.admin.web;

import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.resourceserver.application.ResourceServerAlreadyExistsException;
import com.yigitucun.warden.resourceserver.application.ResourceServerNotFoundException;
import com.yigitucun.warden.resourceserver.application.ResourceServerPage;
import com.yigitucun.warden.resourceserver.application.ResourceServerScopeAlreadyExistsException;
import com.yigitucun.warden.resourceserver.application.ResourceServerScopeNotFoundException;
import com.yigitucun.warden.resourceserver.application.ResourceServerService;
import com.yigitucun.warden.resourceserver.domain.ResourceServer;
import com.yigitucun.warden.resourceserver.domain.ResourceServerScope;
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
@RequestMapping("/admin/realms/{realm}/apis")
public class AdminResourceServerController {

	private static final String HX_REQUEST_HEADER = "HX-Request";
	private static final String HX_REDIRECT_HEADER = "HX-Redirect";

	private final RealmService realmService;
	private final ResourceServerService resourceServerService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminResourceServerController(
			RealmService realmService,
			ResourceServerService resourceServerService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.resourceServerService = resourceServerService;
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
		populateListModel(model, realm, query.trim(), page, size, authentication, csrfToken,
				"", "", "", "", false, null);
		return "pages/admin/apis/list";
	}

	@PostMapping
	public String create(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "name", defaultValue = "") String name,
			@RequestParam(name = "identifier", defaultValue = "") String identifier,
			@RequestParam(name = "description", defaultValue = "") String description,
			@RequestParam(name = "accessTokenTtlSeconds", defaultValue = "") String accessTokenTtlSeconds,
			@RequestParam(name = "enabled", defaultValue = "false") boolean enabled,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		try {
			Integer ttl = parseOptionalPositiveInt(accessTokenTtlSeconds);
			ResourceServer created = this.resourceServerService.create(
					realm.id(),
					identifier,
					name,
					description,
					ttl,
					enabled
			);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.RESOURCE_SERVER_CREATED,
					"RESOURCE_SERVER",
					created.id().toString(),
					request,
					created.identifier()
			);
			String statusMessage = this.localizer.text("admin.apis.status.created");
			String redirectTarget = "/admin/realms/" + realm.name() + "/apis/" + created.id();
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				response.setHeader(HX_REDIRECT_HEADER, redirectTarget);
				populateListModel(model, realm, "", 0, 25, authentication, csrfToken,
						"", "", "", "", false, null);
				return "pages/admin/apis/list";
			}
			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return "redirect:" + redirectTarget;
		}
		catch (ResourceServerAlreadyExistsException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			populateListModel(model, realm, "", 0, 25, authentication, csrfToken,
					name, identifier, description, accessTokenTtlSeconds, true,
					this.localizer.text("admin.apis.error.alreadyExists", identifier.trim()));
			return "pages/admin/apis/list";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateListModel(model, realm, "", 0, 25, authentication, csrfToken,
					name, identifier, description, accessTokenTtlSeconds, true,
					resolveValidationError(ex));
			return "pages/admin/apis/list";
		}
	}

	@GetMapping("/{id}")
	public String detail(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		ResourceServer server = getServerOrNotFound(realm, id);
		List<ResourceServerScope> scopes = this.resourceServerService.findScopes(realm.id(), server.id());
		populateDetailModel(model, realm, server, scopes, authentication, csrfToken,
				server.name(),
				server.description() != null ? server.description() : "",
				server.accessTokenTtlSeconds() != null ? server.accessTokenTtlSeconds().toString() : "",
				server.enabled(),
				null, false, "", "", null);
		return "pages/admin/apis/detail";
	}

	@PostMapping("/{id}")
	public String update(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "name", defaultValue = "") String name,
			@RequestParam(name = "description", defaultValue = "") String description,
			@RequestParam(name = "accessTokenTtlSeconds", defaultValue = "") String accessTokenTtlSeconds,
			@RequestParam(name = "enabled", defaultValue = "false") boolean enabled,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		ResourceServer existing = getServerOrNotFound(realm, id);
		try {
			Integer ttl = parseOptionalPositiveInt(accessTokenTtlSeconds);
			ResourceServer updated = this.resourceServerService.update(
					realm.id(),
					existing.id(),
					name,
					description,
					ttl,
					enabled
			);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.RESOURCE_SERVER_UPDATED,
					"RESOURCE_SERVER",
					updated.id().toString(),
					request,
					updated.identifier()
			);
			String statusMessage = this.localizer.text("admin.apis.status.updated");
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				List<ResourceServerScope> scopes = this.resourceServerService.findScopes(realm.id(), updated.id());
				populateDetailModel(model, realm, updated, scopes, authentication, csrfToken,
						updated.name(),
						updated.description() != null ? updated.description() : "",
						updated.accessTokenTtlSeconds() != null ? updated.accessTokenTtlSeconds().toString() : "",
						updated.enabled(),
						null, false, "", "", null);
				return "pages/admin/apis/detail";
			}
			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/apis/" + updated.id();
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			List<ResourceServerScope> scopes = this.resourceServerService.findScopes(realm.id(), existing.id());
			populateDetailModel(model, realm, existing, scopes, authentication, csrfToken,
					name, description, accessTokenTtlSeconds, enabled,
					resolveValidationError(ex), false, "", "", null);
			return "pages/admin/apis/detail";
		}
	}

	@PostMapping("/{id}/status")
	public String updateStatus(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "enabled") boolean enabled,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		ResourceServer existing = getServerOrNotFound(realm, id);
		ResourceServer updated = this.resourceServerService.setEnabled(realm.id(), existing.id(), enabled);
		this.auditLogService.recordForActor(
				realm.id(),
				authentication,
				AuditAction.RESOURCE_SERVER_UPDATED,
				"RESOURCE_SERVER",
				updated.id().toString(),
				request,
				updated.identifier()
		);
		String statusMessage = this.localizer.text(
				updated.enabled() ? "admin.apis.status.enabled" : "admin.apis.status.disabled");
		if (isHtmxRequest(hxRequest)) {
			WardenToastHeaders.addSuccess(response, statusMessage);
			AdminLayoutModel layout = this.layoutSupport.createLayout("apis", realm.name(), authentication, csrfToken);
			long scopeCount = this.resourceServerService.findScopes(realm.id(), updated.id()).size();
			model.addAttribute("layout", layout);
			model.addAttribute("realm", realm);
			model.addAttribute("resourceServer", updated);
			model.addAttribute("scopeCount", scopeCount);
			return "pages/admin/apis/row";
		}
		redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
		return "redirect:/admin/realms/" + realm.name() + "/apis";
	}

	@PostMapping("/{id}/scopes")
	public String addScope(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "scopeName", defaultValue = "") String scopeName,
			@RequestParam(name = "scopeDescription", defaultValue = "") String scopeDescription,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		ResourceServer server = getServerOrNotFound(realm, id);
		try {
			ResourceServerScope scope = this.resourceServerService.addScope(
					realm.id(), server.id(), scopeName, scopeDescription);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.RESOURCE_SERVER_SCOPE_ADDED,
					"RESOURCE_SERVER",
					server.id().toString(),
					request,
					server.identifier() + ":" + scope.name()
			);
			String statusMessage = this.localizer.text("admin.apis.scopes.status.added", scope.name());
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				List<ResourceServerScope> scopes = this.resourceServerService.findScopes(realm.id(), server.id());
				AdminLayoutModel layout = this.layoutSupport.createLayout("apis", realm.name(), authentication, csrfToken);
				populateScopesModel(model, layout, realm, server, scopes, false, "", "", null);
				return "pages/admin/apis/scopesSection";
			}
			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/apis/" + server.id();
		}
		catch (ResourceServerScopeAlreadyExistsException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.localizer.text("admin.apis.scopes.error.alreadyExists", scopeName.trim());
			List<ResourceServerScope> scopes = this.resourceServerService.findScopes(realm.id(), server.id());
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("apis", realm.name(), authentication, csrfToken);
				populateScopesModel(model, layout, realm, server, scopes, true, scopeName, scopeDescription, errorMessage);
				return "pages/admin/apis/scopesSection";
			}
			populateDetailModel(model, realm, server, scopes, authentication, csrfToken,
					server.name(),
					server.description() != null ? server.description() : "",
					server.accessTokenTtlSeconds() != null ? server.accessTokenTtlSeconds().toString() : "",
					server.enabled(),
					null, true, scopeName, scopeDescription, errorMessage);
			return "pages/admin/apis/detail";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveValidationError(ex);
			List<ResourceServerScope> scopes = this.resourceServerService.findScopes(realm.id(), server.id());
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("apis", realm.name(), authentication, csrfToken);
				populateScopesModel(model, layout, realm, server, scopes, true, scopeName, scopeDescription, errorMessage);
				return "pages/admin/apis/scopesSection";
			}
			populateDetailModel(model, realm, server, scopes, authentication, csrfToken,
					server.name(),
					server.description() != null ? server.description() : "",
					server.accessTokenTtlSeconds() != null ? server.accessTokenTtlSeconds().toString() : "",
					server.enabled(),
					null, true, scopeName, scopeDescription, errorMessage);
			return "pages/admin/apis/detail";
		}
	}

	@DeleteMapping("/{id}/scopes/{scopeId}")
	public String deleteScopeHtmx(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@PathVariable("scopeId") UUID scopeId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performDeleteScope(realmName, id, scopeId, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	@PostMapping("/{id}/scopes/{scopeId}/delete")
	public String deleteScopePost(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@PathVariable("scopeId") UUID scopeId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performDeleteScope(realmName, id, scopeId, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	private String performDeleteScope(
			String realmName,
			UUID id,
			UUID scopeId,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		ResourceServer server = getServerOrNotFound(realm, id);
		ResourceServerScope deleted;
		try {
			deleted = this.resourceServerService.deleteScope(realm.id(), server.id(), scopeId);
		}
		catch (ResourceServerScopeNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Scope not found: " + scopeId, ex);
		}
		this.auditLogService.recordForActor(
				realm.id(),
				authentication,
				AuditAction.RESOURCE_SERVER_SCOPE_REMOVED,
				"RESOURCE_SERVER",
				server.id().toString(),
				request,
				server.identifier() + ":" + deleted.name()
		);
		String statusMessage = this.localizer.text("admin.apis.scopes.status.deleted", deleted.name());
		if (isHtmxRequest(hxRequest)) {
			WardenToastHeaders.addSuccess(response, statusMessage);
			List<ResourceServerScope> scopes = this.resourceServerService.findScopes(realm.id(), server.id());
			AdminLayoutModel layout = this.layoutSupport.createLayout("apis", realm.name(), authentication, csrfToken);
			populateScopesModel(model, layout, realm, server, scopes, false, "", "", null);
			return "pages/admin/apis/scopesSection";
		}
		redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
		return "redirect:/admin/realms/" + realm.name() + "/apis/" + server.id();
	}

	@DeleteMapping("/{id}")
	public String deleteHtmx(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes
	) {
		return performDelete(realmName, id, hxRequest, authentication, request, response, redirectAttributes);
	}

	@PostMapping("/{id}/delete")
	public String deletePost(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes
	) {
		return performDelete(realmName, id, hxRequest, authentication, request, response, redirectAttributes);
	}

	private String performDelete(
			String realmName,
			UUID id,
			String hxRequest,
			Authentication authentication,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		ResourceServer existing = getServerOrNotFound(realm, id);
		this.resourceServerService.delete(realm.id(), existing.id());
		this.auditLogService.recordForActor(
				realm.id(),
				authentication,
				AuditAction.RESOURCE_SERVER_DELETED,
				"RESOURCE_SERVER",
				existing.id().toString(),
				request,
				existing.identifier()
		);
		String statusMessage = this.localizer.text("admin.apis.status.deleted");
		String redirectTarget = "/admin/realms/" + realm.name() + "/apis";
		if (isHtmxRequest(hxRequest)) {
			WardenToastHeaders.addSuccess(response, statusMessage);
			response.setHeader(HX_REDIRECT_HEADER, redirectTarget);
			response.setStatus(HttpStatus.OK.value());
			return "pages/admin/apis/list";
		}
		redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
		return "redirect:" + redirectTarget;
	}

	private void populateListModel(
			Model model,
			Realm realm,
			String searchQuery,
			int page,
			int size,
			Authentication authentication,
			CsrfToken csrfToken,
			String formName,
			String formIdentifier,
			String formDescription,
			String formTtl,
			boolean openCreateModal,
			String createErrorMessage
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("apis", realm.name(), authentication, csrfToken);
		ResourceServerPage apiPage = this.resourceServerService.findPageByRealm(realm.id(), searchQuery, page, size);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("apiPage", apiPage);
		model.addAttribute("searchQuery", searchQuery);
		model.addAttribute("formName", formName);
		model.addAttribute("formIdentifier", formIdentifier);
		model.addAttribute("formDescription", formDescription);
		model.addAttribute("formTtl", formTtl);
		model.addAttribute("openCreateModal", openCreateModal);
		model.addAttribute("createErrorMessage", createErrorMessage);
	}

	private void populateDetailModel(
			Model model,
			Realm realm,
			ResourceServer server,
			List<ResourceServerScope> scopes,
			Authentication authentication,
			CsrfToken csrfToken,
			String formName,
			String formDescription,
			String formTtl,
			boolean formEnabled,
			String editErrorMessage,
			boolean openAddScopeModal,
			String scopeFormName,
			String scopeFormDescription,
			String scopeErrorMessage
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("apis", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("resourceServer", server);
		model.addAttribute("formName", formName);
		model.addAttribute("formDescription", formDescription);
		model.addAttribute("formTtl", formTtl);
		model.addAttribute("formEnabled", formEnabled);
		model.addAttribute("editErrorMessage", editErrorMessage);
		populateScopesModel(model, layout, realm, server, scopes, openAddScopeModal, scopeFormName, scopeFormDescription, scopeErrorMessage);
	}

	private void populateScopesModel(
			Model model,
			AdminLayoutModel layout,
			Realm realm,
			ResourceServer server,
			List<ResourceServerScope> scopes,
			boolean openAddScopeModal,
			String scopeFormName,
			String scopeFormDescription,
			String scopeErrorMessage
	) {
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("resourceServer", server);
		model.addAttribute("scopes", scopes);
		model.addAttribute("openAddScopeModal", openAddScopeModal);
		model.addAttribute("scopeFormName", scopeFormName);
		model.addAttribute("scopeFormDescription", scopeFormDescription);
		model.addAttribute("scopeErrorMessage", scopeErrorMessage);
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private ResourceServer getServerOrNotFound(Realm realm, UUID id) {
		try {
			return this.resourceServerService.getById(realm.id(), id);
		}
		catch (ResourceServerNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Resource server not found: " + id, ex);
		}
	}

	private static Integer parseOptionalPositiveInt(String raw) {
		if (raw == null || raw.isBlank()) {
			return null;
		}
		try {
			int value = Integer.parseInt(raw.trim());
			if (value <= 0) {
				throw new IllegalArgumentException("Access token TTL override must be positive");
			}
			return value;
		}
		catch (NumberFormatException ex) {
			throw new IllegalArgumentException("Access token TTL override must be positive", ex);
		}
	}

	private String resolveValidationError(IllegalArgumentException ex) {
		String lower = ex.getMessage() != null ? ex.getMessage().toLowerCase(Locale.ROOT) : "";
		if (lower.contains("identifier")) {
			return this.localizer.text("admin.apis.error.identifierInvalid");
		}
		if (lower.contains("name") && lower.contains("scope")) {
			return this.localizer.text("admin.apis.scopes.error.nameInvalid");
		}
		if (lower.contains("openid")) {
			return this.localizer.text("admin.apis.scopes.error.reserved");
		}
		if (lower.contains("name")) {
			return this.localizer.text("admin.apis.error.nameInvalid");
		}
		if (lower.contains("description")) {
			return this.localizer.text("admin.apis.error.descriptionInvalid");
		}
		if (lower.contains("ttl")) {
			return this.localizer.text("admin.apis.error.ttlInvalid");
		}
		return this.localizer.text("admin.apis.error.validationFailed");
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
