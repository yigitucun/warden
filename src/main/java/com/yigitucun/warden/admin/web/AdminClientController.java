package com.yigitucun.warden.admin.web;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientAlreadyExistsException;
import com.yigitucun.warden.client.application.OAuth2ClientNotFoundException;
import com.yigitucun.warden.client.application.OAuth2ClientPage;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.OAuth2Client;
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
import org.springframework.web.servlet.FlashMap;
import org.springframework.web.servlet.FlashMapManager;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import org.springframework.web.servlet.support.RequestContextUtils;

@Controller
@RequestMapping("/admin/realms/{realm}/clients")
public class AdminClientController {

	private static final String HX_REQUEST_HEADER = "HX-Request";
	private static final String HX_REDIRECT_HEADER = "HX-Redirect";

	private final RealmService realmService;
	private final OAuth2ClientService clientService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminClientController(
			RealmService realmService,
			OAuth2ClientService clientService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.clientService = clientService;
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
		AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);
		String trimmedQuery = query.trim();
		OAuth2ClientPage clientPage = this.clientService.findPageByRealm(realm.id(), trimmedQuery, page, size);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("clientPage", clientPage);
		model.addAttribute("searchQuery", trimmedQuery);
		return "pages/admin/clients/list";
	}

	@GetMapping("/new")
	public String createForm(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		populateCreateModel(model, realm, authentication, csrfToken, AdminClientForm.defaults(), null);
		return "pages/admin/clients/create";
	}

	@PostMapping
	public String create(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "clientId", defaultValue = "") String clientId,
			@RequestParam(name = "clientName", defaultValue = "") String clientName,
			@RequestParam(name = "clientType", defaultValue = "") String clientType,
			@RequestParam(name = "authenticationMethods", required = false) List<String> authenticationMethods,
			@RequestParam(name = "grantTypes", required = false) List<String> grantTypes,
			@RequestParam(name = "redirectUris", defaultValue = "") String redirectUrisText,
			@RequestParam(name = "postLogoutRedirectUris", defaultValue = "") String postLogoutRedirectUrisText,
			@RequestParam(name = "scopes", defaultValue = "") String scopesText,
			@RequestParam(name = "requirePkce", defaultValue = "false") boolean requirePkce,
			@RequestParam(name = "requireConsent", defaultValue = "false") boolean requireConsent,
			@RequestParam(name = "includeGroupsClaim", defaultValue = "false") boolean includeGroupsClaim,
			@RequestParam(name = "accessTokenTtlSeconds", defaultValue = "") String accessTokenTtlSeconds,
			@RequestParam(name = "refreshTokenTtlSeconds", defaultValue = "") String refreshTokenTtlSeconds,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		String trimmedClientId = clientId.trim();
		String trimmedClientName = clientName.trim();
		List<String> resolvedAuthMethods = resolveCreateAuthMethods(clientType, authenticationMethods);
		boolean isPublic = resolvedAuthMethods.contains(OAuth2ClientService.AUTH_METHOD_NONE);
		List<String> safeGrantTypes = grantTypes != null ? grantTypes : List.of();

		AdminClientForm submittedForm = new AdminClientForm(
				trimmedClientId,
				trimmedClientName,
				isPublic,
				resolvedAuthMethods,
				safeGrantTypes,
				redirectUrisText,
				postLogoutRedirectUrisText,
				scopesText,
				requirePkce,
				requireConsent,
				includeGroupsClaim,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds
		);

		try {
			OAuth2ClientSettings settings = buildSettings(submittedForm);
			OAuth2ClientWithSecret created = this.clientService.create(realm.id(), trimmedClientId, settings);
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.CLIENT_CREATED, "CLIENT", created.client().id().toString(), request, created.client().clientId());
			String redirectTarget = "/admin/realms/" + realm.name() + "/clients/" + created.client().id();

			if (isHtmxRequest(hxRequest)) {
				if (created.rawClientSecret() != null) {
					saveOneTimeSecretFlash(request, response, redirectTarget, created.rawClientSecret());
				}
				response.setHeader(HX_REDIRECT_HEADER, redirectTarget);
				populateCreateModel(model, realm, authentication, csrfToken, AdminClientForm.defaults(), null);
				return "pages/admin/clients/createForm";
			}

			if (created.rawClientSecret() != null) {
				redirectAttributes.addFlashAttribute("generatedClientSecret", created.rawClientSecret());
			}
			return "redirect:" + redirectTarget;
		}
		catch (OAuth2ClientAlreadyExistsException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.localizer.text("admin.clients.error.alreadyExists", trimmedClientId);
			populateCreateModel(model, realm, authentication, csrfToken, submittedForm, errorMessage);
			return isHtmxRequest(hxRequest) ? "pages/admin/clients/createForm" : "pages/admin/clients/create";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveValidationError(ex);
			populateCreateModel(model, realm, authentication, csrfToken, submittedForm, errorMessage);
			return isHtmxRequest(hxRequest) ? "pages/admin/clients/createForm" : "pages/admin/clients/create";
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
		OAuth2Client client = getClientOrNotFound(realm, id);
		AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("client", client);
		model.addAttribute("form", AdminClientForm.fromClient(client));
		if (!model.containsAttribute("generatedClientSecret")) {
			model.addAttribute("generatedClientSecret", null);
		}
		if (!model.containsAttribute("editErrorMessage")) {
			model.addAttribute("editErrorMessage", null);
		}
		if (!model.containsAttribute("editStatusMessage")) {
			model.addAttribute("editStatusMessage", null);
		}
		if (!model.containsAttribute("secretErrorMessage")) {
			model.addAttribute("secretErrorMessage", null);
		}
		if (!model.containsAttribute("secretStatusMessage")) {
			model.addAttribute("secretStatusMessage", null);
		}
		if (!model.containsAttribute("statusUpdateMessage")) {
			model.addAttribute("statusUpdateMessage", null);
		}
		if (!model.containsAttribute("deleteErrorMessage")) {
			model.addAttribute("deleteErrorMessage", null);
		}
		return "pages/admin/clients/detail";
	}

	@PostMapping("/{id}")
	public String update(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "clientName", defaultValue = "") String clientName,
			@RequestParam(name = "authenticationMethods", required = false) List<String> authenticationMethods,
			@RequestParam(name = "grantTypes", required = false) List<String> grantTypes,
			@RequestParam(name = "redirectUris", defaultValue = "") String redirectUrisText,
			@RequestParam(name = "postLogoutRedirectUris", defaultValue = "") String postLogoutRedirectUrisText,
			@RequestParam(name = "scopes", defaultValue = "") String scopesText,
			@RequestParam(name = "requirePkce", defaultValue = "false") boolean requirePkce,
			@RequestParam(name = "requireConsent", defaultValue = "false") boolean requireConsent,
			@RequestParam(name = "includeGroupsClaim", defaultValue = "false") boolean includeGroupsClaim,
			@RequestParam(name = "accessTokenTtlSeconds", defaultValue = "") String accessTokenTtlSeconds,
			@RequestParam(name = "refreshTokenTtlSeconds", defaultValue = "") String refreshTokenTtlSeconds,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		OAuth2Client existing = getClientOrNotFound(realm, id);
		List<String> safeAuthMethods = authenticationMethods != null ? authenticationMethods : List.of();
		List<String> safeGrantTypes = grantTypes != null ? grantTypes : List.of();

		AdminClientForm submittedForm = new AdminClientForm(
				existing.clientId(),
				clientName.trim(),
				existing.isPublic(),
				safeAuthMethods,
				safeGrantTypes,
				redirectUrisText,
				postLogoutRedirectUrisText,
				scopesText,
				requirePkce,
				requireConsent,
				includeGroupsClaim,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds
		);

		try {
			OAuth2ClientSettings settings = buildSettings(submittedForm);
			OAuth2Client updated = this.clientService.update(realm.id(), existing.id(), settings);
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.CLIENT_UPDATED, "CLIENT", updated.id().toString(), request, updated.clientId());
			String statusMessage = this.localizer.text("admin.clients.status.updated");
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", updated);
				model.addAttribute("form", AdminClientForm.fromClient(updated));
				model.addAttribute("editErrorMessage", null);
				model.addAttribute("editStatusMessage", statusMessage);
				return "pages/admin/clients/editForm";
			}
			redirectAttributes.addFlashAttribute("editStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + updated.id();
		}
		catch (OAuth2ClientNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Client not found: " + id, ex);
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveValidationError(ex);
			AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);
			if (isHtmxRequest(hxRequest)) {
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", existing);
				model.addAttribute("form", submittedForm);
				model.addAttribute("editErrorMessage", errorMessage);
				model.addAttribute("editStatusMessage", null);
				return "pages/admin/clients/editForm";
			}
			populateDetailModel(model, layout, realm, existing, submittedForm,
					null, errorMessage, null, null, null, null, null);
			return "pages/admin/clients/detail";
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
		OAuth2Client existing = getClientOrNotFound(realm, id);
		try {
			OAuth2Client updated = this.clientService.setEnabled(realm.id(), existing.id(), enabled);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					updated.enabled() ? AuditAction.CLIENT_ENABLED : AuditAction.CLIENT_DISABLED,
					"CLIENT",
					updated.id().toString(),
					request,
					updated.clientId()
			);
			String statusMessage = this.localizer.text(
					updated.enabled() ? "admin.clients.status.enabled" : "admin.clients.status.disabled"
			);
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", updated);
				if ("row".equals(view)) {
					return "pages/admin/clients/row";
				}
				model.addAttribute("statusUpdateMessage", statusMessage);
				return "pages/admin/clients/statusSection";
			}
			if ("row".equals(view)) {
				return "redirect:/admin/realms/" + realm.name() + "/clients";
			}
			redirectAttributes.addFlashAttribute("statusUpdateMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + updated.id();
		}
		catch (OAuth2ClientNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Client not found: " + id, ex);
		}
	}

	@PostMapping("/{id}/secret/rotate")
	public String rotateSecret(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		OAuth2Client existing = getClientOrNotFound(realm, id);
		try {
			OAuth2ClientWithSecret rotated = this.clientService.rotateSecret(realm.id(), existing.id());
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.CLIENT_SECRET_ROTATED, "CLIENT", rotated.client().id().toString(), request, rotated.client().clientId());
			String statusMessage = this.localizer.text("admin.clients.status.secretRotated");
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", rotated.client());
				model.addAttribute("generatedClientSecret", rotated.rawClientSecret());
				model.addAttribute("secretErrorMessage", null);
				model.addAttribute("secretStatusMessage", statusMessage);
				return "pages/admin/clients/secretSection";
			}
			redirectAttributes.addFlashAttribute("generatedClientSecret", rotated.rawClientSecret());
			redirectAttributes.addFlashAttribute("secretStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + rotated.client().id();
		}
		catch (OAuth2ClientNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Client not found: " + id, ex);
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.localizer.text("admin.clients.error.publicNoSecret");
			AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);
			if (isHtmxRequest(hxRequest)) {
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", existing);
				model.addAttribute("generatedClientSecret", null);
				model.addAttribute("secretErrorMessage", errorMessage);
				model.addAttribute("secretStatusMessage", null);
				return "pages/admin/clients/secretSection";
			}
			populateDetailModel(model, layout, realm, existing, AdminClientForm.fromClient(existing),
					null, null, null, errorMessage, null, null, null);
			return "pages/admin/clients/detail";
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
		OAuth2Client existing = getClientOrNotFound(realm, id);
		try {
			this.clientService.delete(realm.id(), existing.id());
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.CLIENT_DELETED, "CLIENT", existing.id().toString(), request, existing.clientId());
			String redirectTarget = "/admin/realms/" + realm.name() + "/clients";
			if (isHtmxRequest(hxRequest)) {
				response.setHeader(HX_REDIRECT_HEADER, redirectTarget);
				AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", existing);
				model.addAttribute("deleteErrorMessage", null);
				return "pages/admin/clients/dangerSection";
			}
			return "redirect:" + redirectTarget;
		}
		catch (OAuth2ClientNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Client not found: " + id, ex);
		}
	}

	private void saveOneTimeSecretFlash(
			HttpServletRequest request,
			HttpServletResponse response,
			String redirectTarget,
			String rawClientSecret
	) {
		FlashMap flashMap = RequestContextUtils.getOutputFlashMap(request);
		flashMap.put("generatedClientSecret", rawClientSecret);
		flashMap.setTargetRequestPath(redirectTarget);
		FlashMapManager flashMapManager = RequestContextUtils.getFlashMapManager(request);
		if (flashMapManager != null) {
			flashMapManager.saveOutputFlashMap(flashMap, request, response);
		}
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private OAuth2Client getClientOrNotFound(Realm realm, UUID id) {
		return this.clientService.findById(realm.id(), id)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Client not found: " + id));
	}

	private void populateCreateModel(
			Model model,
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			AdminClientForm form,
			String errorMessage
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("form", form);
		model.addAttribute("errorMessage", errorMessage);
	}

	private void populateDetailModel(
			Model model,
			AdminLayoutModel layout,
			Realm realm,
			OAuth2Client client,
			AdminClientForm form,
			String generatedClientSecret,
			String editErrorMessage,
			String editStatusMessage,
			String secretErrorMessage,
			String secretStatusMessage,
			String statusUpdateMessage,
			String deleteErrorMessage
	) {
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("client", client);
		model.addAttribute("form", form);
		model.addAttribute("generatedClientSecret", generatedClientSecret);
		model.addAttribute("editErrorMessage", editErrorMessage);
		model.addAttribute("editStatusMessage", editStatusMessage);
		model.addAttribute("secretErrorMessage", secretErrorMessage);
		model.addAttribute("secretStatusMessage", secretStatusMessage);
		model.addAttribute("statusUpdateMessage", statusUpdateMessage);
		model.addAttribute("deleteErrorMessage", deleteErrorMessage);
	}

	private static List<String> resolveCreateAuthMethods(String clientType, List<String> authenticationMethods) {
		if ("public".equalsIgnoreCase(clientType)) {
			return List.of(OAuth2ClientService.AUTH_METHOD_NONE);
		}
		if (authenticationMethods == null) {
			return List.of();
		}
		return authenticationMethods;
	}

	private static OAuth2ClientSettings buildSettings(AdminClientForm form) {
		int accessTtl = parsePositiveInt(form.accessTokenTtlSeconds(), "Access token TTL");
		int refreshTtl = parsePositiveInt(form.refreshTokenTtlSeconds(), "Refresh token TTL");
		return new OAuth2ClientSettings(
				form.clientName(),
				form.authenticationMethods(),
				form.grantTypes(),
				parseLines(form.redirectUrisText()),
				parseLines(form.postLogoutRedirectUrisText()),
				parseScopes(form.scopesText()),
				form.requirePkce(),
				form.requireConsent(),
				form.includeGroupsClaim(),
				accessTtl,
				refreshTtl
		);
	}

	private static int parsePositiveInt(String raw, String fieldName) {
		if (raw == null || raw.isBlank()) {
			throw new IllegalArgumentException(fieldName + " must be positive");
		}
		try {
			int value = Integer.parseInt(raw.trim());
			if (value <= 0) {
				throw new IllegalArgumentException(fieldName + " must be positive");
			}
			return value;
		}
		catch (NumberFormatException ex) {
			throw new IllegalArgumentException(fieldName + " must be positive", ex);
		}
	}

	private static List<String> parseLines(String text) {
		if (text == null || text.isBlank()) {
			return List.of();
		}
		return Arrays.stream(text.split("\\r?\\n"))
				.map(String::trim)
				.filter(line -> !line.isEmpty())
				.toList();
	}

	private static List<String> parseScopes(String text) {
		if (text == null || text.isBlank()) {
			return List.of();
		}
		return Arrays.stream(text.split("[\\s,]+"))
				.map(String::trim)
				.filter(scope -> !scope.isEmpty())
				.toList();
	}

	private String resolveValidationError(IllegalArgumentException ex) {
		String message = ex.getMessage() != null ? ex.getMessage().toLowerCase(Locale.ROOT) : "";
		if (message.contains("client id must not be blank")) {
			return this.localizer.text("admin.clients.error.clientIdRequired");
		}
		if (message.contains("client id")) {
			return this.localizer.text("admin.clients.error.clientIdInvalid");
		}
		if (message.contains("client name")) {
			return this.localizer.text("admin.clients.error.clientNameRequired");
		}
		if (message.contains("switch a public client")) {
			return this.localizer.text("admin.clients.error.publicToConfidential");
		}
		if (message.contains("cannot be combined")) {
			return this.localizer.text("admin.clients.error.authMethodConflict");
		}
		if (message.contains("authentication method")) {
			return this.localizer.text("admin.clients.error.authMethodRequired");
		}
		if (message.contains("client_credentials")) {
			return this.localizer.text("admin.clients.error.publicClientCredentials");
		}
		if (message.contains("grant type")) {
			return this.localizer.text("admin.clients.error.grantTypeRequired");
		}
		if (message.contains("pkce")) {
			return this.localizer.text("admin.clients.error.publicRequiresPkce");
		}
		if (message.contains("at least one redirect uri")) {
			return this.localizer.text("admin.clients.error.redirectUriRequired");
		}
		if (message.contains("redirect uri")) {
			return this.localizer.text("admin.clients.error.redirectUriInvalid");
		}
		if (message.contains("scope")) {
			return this.localizer.text("admin.clients.error.scopeInvalid");
		}
		if (message.contains("ttl")) {
			return this.localizer.text("admin.clients.error.ttlInvalid");
		}
		return this.localizer.text("admin.clients.error.validationFailed");
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
