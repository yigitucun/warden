package com.yigitucun.warden.admin.web;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.idp.application.IdentityProviderAlreadyExistsException;
import com.yigitucun.warden.idp.application.IdentityProviderNotFoundException;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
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
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

@Controller
@RequestMapping("/admin/realms/{realm}/identity-providers")
public class AdminIdentityProviderController {

	private static final String ACTIVE_NAV = "identity-providers";
	private static final String HX_REQUEST_HEADER = "HX-Request";
	private static final String HX_REDIRECT_HEADER = "HX-Redirect";

	private final RealmService realmService;
	private final IdentityProviderService identityProviderService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminIdentityProviderController(
			RealmService realmService,
			IdentityProviderService identityProviderService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.identityProviderService = identityProviderService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	@GetMapping
	public String list(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		List<IdentityProvider> providers = this.identityProviderService.findAllByRealm(realm.id());
		List<IdentityProviderType> availableTypes = computeAvailableTypes(providers);
		AdminLayoutModel layout = this.layoutSupport.createLayout(ACTIVE_NAV, realm.name(), authentication, csrfToken);

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("providers", providers);
		model.addAttribute("availableTypes", availableTypes);
		return "pages/admin/idp/list";
	}

	@GetMapping("/new")
	public String createForm(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "type", required = false) String requestedType,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		List<IdentityProviderType> availableTypes = computeAvailableTypes(
				this.identityProviderService.findAllByRealm(realm.id())
		);
		if (availableTypes.isEmpty()) {
			return "redirect:/admin/realms/" + realm.name() + "/identity-providers";
		}

		IdentityProviderType selectedType = resolveInitialType(requestedType, availableTypes);
		populateCreateModel(
				model,
				realm,
				availableTypes,
				authentication,
				csrfToken,
				AdminIdentityProviderForm.defaultsFor(selectedType),
				null
		);
		return "pages/admin/idp/create";
	}

	@PostMapping
	public String create(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "providerType", defaultValue = "") String providerTypeRaw,
			@RequestParam(name = "displayName", defaultValue = "") String displayName,
			@RequestParam(name = "enabled", defaultValue = "false") boolean enabled,
			@RequestParam(name = "clientId", defaultValue = "") String clientId,
			@RequestParam(name = "clientSecret", defaultValue = "") String clientSecret,
			@RequestParam(name = "scopes", defaultValue = "") String scopes,
			@RequestParam(name = "autoCreateUsers", defaultValue = "false") boolean autoCreateUsers,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		AdminIdentityProviderForm submittedForm = new AdminIdentityProviderForm(
				providerTypeRaw.trim(),
				displayName.trim(),
				enabled,
				clientId.trim(),
				scopes.trim(),
				autoCreateUsers
		);
		List<IdentityProviderType> availableTypes = computeAvailableTypes(
				this.identityProviderService.findAllByRealm(realm.id())
		);

		try {
			IdentityProviderType type = IdentityProviderType.parseType(providerTypeRaw);
			IdentityProvider created = this.identityProviderService.create(
					realm.id(),
					type,
					displayName,
					enabled,
					clientId,
					clientSecret,
					scopes,
					autoCreateUsers
			);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.IDP_CONFIGURED,
					"IDENTITY_PROVIDER",
					created.id().toString(),
					request,
					"provider=" + created.alias() + ", enabled=" + created.enabled()
			);

			String redirectTarget = "/admin/realms/" + realm.name() + "/identity-providers/" + created.id();
			if (isHtmxRequest(hxRequest)) {
				response.setHeader(HX_REDIRECT_HEADER, redirectTarget);
				populateCreateModel(
						model,
						realm,
						List.of(type),
						authentication,
						csrfToken,
						AdminIdentityProviderForm.fromProvider(created),
						null
				);
				return "pages/admin/idp/createForm";
			}
			return "redirect:" + redirectTarget;
		}
		catch (IdentityProviderAlreadyExistsException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.localizer.text("admin.idp.error.alreadyExists");
			List<IdentityProviderType> typesForForm = availableTypes.isEmpty()
					? List.of(IdentityProviderType.values())
					: availableTypes;
			populateCreateModel(model, realm, typesForForm, authentication, csrfToken, submittedForm, errorMessage);
			return isHtmxRequest(hxRequest) ? "pages/admin/idp/createForm" : "pages/admin/idp/create";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveValidationError(ex, true);
			List<IdentityProviderType> typesForForm = availableTypes.isEmpty()
					? List.of(IdentityProviderType.values())
					: availableTypes;
			populateCreateModel(model, realm, typesForForm, authentication, csrfToken, submittedForm, errorMessage);
			return isHtmxRequest(hxRequest) ? "pages/admin/idp/createForm" : "pages/admin/idp/create";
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
		IdentityProvider provider = getProviderOrNotFound(realm, id);
		AdminLayoutModel layout = this.layoutSupport.createLayout(ACTIVE_NAV, realm.name(), authentication, csrfToken);

		populateDetailModel(
				model,
				layout,
				realm,
				provider,
				AdminIdentityProviderForm.fromProvider(provider),
				null,
				model.containsAttribute("editStatusMessage") ? (String) model.getAttribute("editStatusMessage") : null,
				model.containsAttribute("statusUpdateMessage") ? (String) model.getAttribute("statusUpdateMessage") : null,
				null
		);
		return "pages/admin/idp/detail";
	}

	@PostMapping("/{id}")
	public String update(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "displayName", defaultValue = "") String displayName,
			@RequestParam(name = "clientId", defaultValue = "") String clientId,
			@RequestParam(name = "clientSecret", defaultValue = "") String clientSecret,
			@RequestParam(name = "scopes", defaultValue = "") String scopes,
			@RequestParam(name = "autoCreateUsers", defaultValue = "false") boolean autoCreateUsers,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		IdentityProvider existing = getProviderOrNotFound(realm, id);
		AdminIdentityProviderForm submittedForm = new AdminIdentityProviderForm(
				existing.providerType().name(),
				displayName.trim(),
				existing.enabled(),
				clientId.trim(),
				scopes.trim(),
				autoCreateUsers
		);

		try {
			IdentityProvider updated = this.identityProviderService.update(
					realm.id(),
					existing.id(),
					displayName,
					clientId,
					clientSecret,
					scopes,
					autoCreateUsers
			);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.IDP_CONFIGURED,
					"IDENTITY_PROVIDER",
					updated.id().toString(),
					request,
					"provider=" + updated.alias() + ", enabled=" + updated.enabled()
			);
			String statusMessage = this.localizer.text("admin.idp.status.saved");
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout(ACTIVE_NAV, realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("provider", updated);
				model.addAttribute("form", AdminIdentityProviderForm.fromProvider(updated));
				model.addAttribute("editErrorMessage", null);
				model.addAttribute("editStatusMessage", statusMessage);
				return "pages/admin/idp/editForm";
			}
			redirectAttributes.addFlashAttribute("editStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/identity-providers/" + updated.id();
		}
		catch (IdentityProviderNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Identity provider not found: " + id, ex);
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveValidationError(ex, false);
			AdminLayoutModel layout = this.layoutSupport.createLayout(ACTIVE_NAV, realm.name(), authentication, csrfToken);
			if (isHtmxRequest(hxRequest)) {
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("provider", existing);
				model.addAttribute("form", submittedForm);
				model.addAttribute("editErrorMessage", errorMessage);
				model.addAttribute("editStatusMessage", null);
				return "pages/admin/idp/editForm";
			}
			populateDetailModel(model, layout, realm, existing, submittedForm, errorMessage, null, null, null);
			return "pages/admin/idp/detail";
		}
	}

	@PostMapping("/{id}/status")
	public String setEnabled(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam("enabled") boolean enabled,
			@RequestParam(name = "view", defaultValue = "detail") String view,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		IdentityProvider existing = getProviderOrNotFound(realm, id);
		try {
			IdentityProvider updated = this.identityProviderService.setEnabled(realm.id(), existing.id(), enabled);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.IDP_CONFIGURED,
					"IDENTITY_PROVIDER",
					updated.id().toString(),
					request,
					"provider=" + updated.alias() + ", enabled=" + updated.enabled()
			);
			String statusMessage = this.localizer.text(
					updated.enabled() ? "admin.idp.status.enabled" : "admin.idp.status.disabled"
			);
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout(ACTIVE_NAV, realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("provider", updated);
				if ("row".equals(view)) {
					return "pages/admin/idp/row";
				}
				model.addAttribute("statusUpdateMessage", statusMessage);
				return "pages/admin/idp/statusSection";
			}
			if ("row".equals(view)) {
				return "redirect:/admin/realms/" + realm.name() + "/identity-providers";
			}
			redirectAttributes.addFlashAttribute("statusUpdateMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/identity-providers/" + updated.id();
		}
		catch (IdentityProviderNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Identity provider not found: " + id, ex);
		}
	}

	@DeleteMapping("/{id}")
	public String delete(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		return performDelete(realmName, id, hxRequest, authentication, csrfToken, request, response, model);
	}

	@PostMapping("/{id}/delete")
	public String deleteViaPost(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		return performDelete(realmName, id, hxRequest, authentication, csrfToken, request, response, model);
	}

	private String performDelete(
			String realmName,
			UUID id,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		IdentityProvider existing = getProviderOrNotFound(realm, id);
		try {
			this.identityProviderService.delete(realm.id(), existing.id());
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.IDP_DELETED,
					"IDENTITY_PROVIDER",
					existing.id().toString(),
					request,
					"provider=" + existing.alias()
			);
			String redirectTarget = "/admin/realms/" + realm.name() + "/identity-providers";
			if (isHtmxRequest(hxRequest)) {
				response.setHeader(HX_REDIRECT_HEADER, redirectTarget);
				AdminLayoutModel layout = this.layoutSupport.createLayout(ACTIVE_NAV, realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("provider", existing);
				model.addAttribute("deleteErrorMessage", null);
				return "pages/admin/idp/dangerSection";
			}
			return "redirect:" + redirectTarget;
		}
		catch (IdentityProviderNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Identity provider not found: " + id, ex);
		}
	}

	private void populateCreateModel(
			Model model,
			Realm realm,
			List<IdentityProviderType> availableTypes,
			Authentication authentication,
			CsrfToken csrfToken,
			AdminIdentityProviderForm form,
			String errorMessage
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout(ACTIVE_NAV, realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("availableTypes", availableTypes);
		model.addAttribute("form", form);
		model.addAttribute("googleCallbackUrl", buildCallbackUrl(realm, IdentityProviderType.GOOGLE.alias()));
		model.addAttribute("githubCallbackUrl", buildCallbackUrl(realm, IdentityProviderType.GITHUB.alias()));
		model.addAttribute("errorMessage", errorMessage);
	}

	private static void populateDetailModel(
			Model model,
			AdminLayoutModel layout,
			Realm realm,
			IdentityProvider provider,
			AdminIdentityProviderForm form,
			String editErrorMessage,
			String editStatusMessage,
			String statusUpdateMessage,
			String deleteErrorMessage
	) {
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("provider", provider);
		model.addAttribute("form", form);
		model.addAttribute("callbackUrl", buildCallbackUrl(realm, provider.alias()));
		model.addAttribute("editErrorMessage", editErrorMessage);
		model.addAttribute("editStatusMessage", editStatusMessage);
		model.addAttribute("statusUpdateMessage", statusUpdateMessage);
		model.addAttribute("deleteErrorMessage", deleteErrorMessage);
	}

	private static String buildCallbackUrl(Realm realm, String alias) {
		return ServletUriComponentsBuilder.fromCurrentContextPath()
				.path("/realms/{realm}/broker/{alias}/callback")
				.buildAndExpand(realm.name(), alias)
				.toUriString();
	}

	private static List<IdentityProviderType> computeAvailableTypes(List<IdentityProvider> configuredProviders) {
		Set<IdentityProviderType> configured = configuredProviders.stream()
				.map(IdentityProvider::providerType)
				.collect(Collectors.toSet());
		return Arrays.stream(IdentityProviderType.values())
				.filter(type -> !configured.contains(type))
				.toList();
	}

	private static IdentityProviderType resolveInitialType(String requestedType, List<IdentityProviderType> availableTypes) {
		if (requestedType != null && !requestedType.isBlank()) {
			for (IdentityProviderType type : availableTypes) {
				if (type.name().equalsIgnoreCase(requestedType.trim())
						|| type.alias().equalsIgnoreCase(requestedType.trim())) {
					return type;
				}
			}
		}
		return availableTypes.getFirst();
	}

	private String resolveValidationError(IllegalArgumentException ex, boolean creating) {
		String msg = ex.getMessage() != null ? ex.getMessage().toLowerCase(Locale.ROOT) : "";
		if (msg.contains("client id")) {
			return this.localizer.text("admin.idp.error.clientIdRequired");
		}
		if (creating && msg.contains("client secret")) {
			return this.localizer.text("admin.idp.error.clientSecretRequired");
		}
		if (msg.contains("provider type")) {
			return this.localizer.text("admin.idp.error.typeInvalid");
		}
		return this.localizer.text("admin.idp.error.invalid");
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private IdentityProvider getProviderOrNotFound(Realm realm, UUID id) {
		return this.identityProviderService.findById(realm.id(), id)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Identity provider not found: " + id));
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
