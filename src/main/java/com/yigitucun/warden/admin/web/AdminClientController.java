package com.yigitucun.warden.admin.web;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientAlreadyExistsException;
import com.yigitucun.warden.client.application.OAuth2ClientNotFoundException;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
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

@Controller
@RequestMapping("/admin/realms/{realm}/clients")
public class AdminClientController {

	private final OAuth2ClientService clientService;
	private final AuditLogService auditLogService;
	private final AdminClientViewSupport support;
	private final WardenLocalizer localizer;

	public AdminClientController(
			OAuth2ClientService clientService,
			AuditLogService auditLogService,
			AdminClientViewSupport support,
			WardenLocalizer localizer
	) {
		this.clientService = clientService;
		this.auditLogService = auditLogService;
		this.support = support;
		this.localizer = localizer;
	}

	@GetMapping
	public String list(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			@RequestParam(name = "create", defaultValue = "false") boolean openCreateModal,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		this.support.populateListModel(model, realm, query, page, size, authentication, csrfToken,
				AdminClientForm.modalDefaults(), null, openCreateModal);
		return "pages/admin/clients/list";
	}

	@GetMapping("/new")
	public String createForm(@PathVariable("realm") String realmName) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		return "redirect:/admin/realms/" + realm.name() + "/clients?create=1";
	}

	@PostMapping
	public String create(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "clientId", defaultValue = "") String clientId,
			@RequestParam(name = "clientName", defaultValue = "") String clientName,
			@RequestParam(name = "applicationType", defaultValue = "REGULAR_WEB") String applicationType,
			@RequestParam(name = "description", defaultValue = "") String description,
			@RequestParam(name = "firstParty", defaultValue = "true") boolean firstParty,
			@RequestParam(name = "thirdParty", defaultValue = "false") boolean thirdParty,
			@RequestParam(name = "quickCreate", defaultValue = "false") boolean quickCreate,
			@RequestParam(name = "clientType", defaultValue = "") String clientType,
			@RequestParam(name = "authenticationMethod", required = false) String authenticationMethod,
			@RequestParam(name = "authenticationMethods", required = false) List<String> authenticationMethods,
			@RequestParam(name = "jwkSetUrl", defaultValue = "") String jwkSetUrl,
			@RequestParam(name = "tokenEndpointAuthSigningAlg", defaultValue = "") String tokenEndpointAuthSigningAlg,
			@RequestParam(name = "x509CertificateSubjectDn", defaultValue = "") String x509CertificateSubjectDn,
			@RequestParam(name = "grantTypes", required = false) List<String> grantTypes,
			@RequestParam(name = "redirectUris", defaultValue = "") String redirectUrisText,
			@RequestParam(name = "postLogoutRedirectUris", defaultValue = "") String postLogoutRedirectUrisText,
			@RequestParam(name = "allowedWebOrigins", defaultValue = "") String allowedWebOriginsText,
			@RequestParam(name = "applicationLoginUri", defaultValue = "") String applicationLoginUri,
			@RequestParam(name = "nonVerifiableCallbackOverride", defaultValue = "inherit") String nonVerifiableCallbackOverride,
			@RequestParam(name = "scopes", defaultValue = "") String scopesText,
			@RequestParam(name = "requirePkce", defaultValue = "false") boolean requirePkce,
			@RequestParam(name = "requireConsent", defaultValue = "false") boolean requireConsent,
			@RequestParam(name = "includeGroupsClaim", defaultValue = "false") boolean includeGroupsClaim,
			@RequestParam(name = "accessTokenTtlSeconds", defaultValue = "") String accessTokenTtlSeconds,
			@RequestParam(name = "refreshTokenTtlSeconds", defaultValue = "") String refreshTokenTtlSeconds,
			@RequestHeader(name = AdminClientViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		String trimmedClientId = clientId.trim();
		String trimmedClientName = clientName.trim();
		boolean effectiveFirstParty = !thirdParty && firstParty;
		boolean useQuickPreset = quickCreate || (
				clientType.isBlank()
						&& (authenticationMethod == null || authenticationMethod.isBlank())
						&& (authenticationMethods == null || authenticationMethods.isEmpty())
						&& (grantTypes == null || grantTypes.isEmpty())
		);

		AdminClientForm submittedForm;
		if (useQuickPreset) {
			OAuth2ApplicationType parsedType = null;
			try {
				parsedType = OAuth2ApplicationType.parse(applicationType);
			}
			catch (IllegalArgumentException ignored) {
				// handled below inside try block
			}
			String presetTypeName = parsedType != null ? parsedType.name() : applicationType;
			OAuth2ClientSettings preset = parsedType != null
					? OAuth2ClientSettings.presetFor(trimmedClientName, parsedType, effectiveFirstParty)
					: null;
			submittedForm = new AdminClientForm(
					trimmedClientId,
					trimmedClientName,
					preset != null && preset.authenticationMethods().contains(OAuth2ClientService.AUTH_METHOD_NONE),
					preset != null ? preset.authenticationMethods() : List.of(),
					preset != null ? preset.grantTypes() : List.of(),
					"",
					"",
					preset != null ? String.join(" ", preset.scopes()) : "",
					preset != null && preset.requirePkce(),
					!effectiveFirstParty,
					false,
					String.valueOf(OAuth2Client.DEFAULT_ACCESS_TOKEN_TTL_SECONDS),
					String.valueOf(OAuth2Client.DEFAULT_REFRESH_TOKEN_TTL_SECONDS),
					presetTypeName,
					effectiveFirstParty,
					"",
					"",
					"",
					"inherit",
					"",
					"RS256",
					""
			);
		}
		else {
			List<String> resolvedAuthMethods = AdminClientViewSupport.resolveCreateAuthMethods(
					clientType, authenticationMethod, authenticationMethods);
			boolean isPublic = resolvedAuthMethods.contains(OAuth2ClientService.AUTH_METHOD_NONE);
			List<String> safeGrantTypes = grantTypes != null ? grantTypes : List.of();
			boolean effectiveRequireConsent = !effectiveFirstParty || requireConsent;
			submittedForm = new AdminClientForm(
					trimmedClientId,
					trimmedClientName,
					isPublic,
					resolvedAuthMethods,
					safeGrantTypes,
					redirectUrisText,
					postLogoutRedirectUrisText,
					scopesText,
					requirePkce,
					effectiveRequireConsent,
					includeGroupsClaim,
					accessTokenTtlSeconds,
					refreshTokenTtlSeconds,
					applicationType,
					effectiveFirstParty,
					description,
					allowedWebOriginsText,
					applicationLoginUri,
					nonVerifiableCallbackOverride,
					jwkSetUrl,
					tokenEndpointAuthSigningAlg,
					x509CertificateSubjectDn
			);
		}

		try {
			OAuth2ClientSettings settings = useQuickPreset
					? OAuth2ClientSettings.presetFor(
							trimmedClientName, OAuth2ApplicationType.parse(applicationType), effectiveFirstParty)
					: AdminClientViewSupport.buildSettings(submittedForm);
			OAuth2ClientWithSecret created = this.clientService.create(realm.id(), trimmedClientId, settings);
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.CLIENT_CREATED, "CLIENT",
					created.client().id().toString(), request, created.client().clientId());
			String redirectTarget = "/admin/realms/" + realm.name() + "/clients/" + created.client().id();

			if (AdminClientViewSupport.isHtmxRequest(hxRequest)) {
				if (created.rawClientSecret() != null) {
					this.support.saveOneTimeSecretFlash(request, response, redirectTarget, created.rawClientSecret());
				}
				response.setHeader(AdminClientViewSupport.HX_REDIRECT_HEADER, redirectTarget);
				if (useQuickPreset) {
					this.support.populateCreateModalModel(
							model, realm, authentication, csrfToken, AdminClientForm.modalDefaults(), null);
					return "pages/admin/clients/createModalForm";
				}
				this.support.populateCreateModel(
						model, realm, authentication, csrfToken, AdminClientForm.defaults(), null);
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
			return renderCreateError(
					realm, authentication, csrfToken, submittedForm, errorMessage, useQuickPreset, hxRequest, model);
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.support.resolveValidationError(ex);
			return renderCreateError(
					realm, authentication, csrfToken, submittedForm, errorMessage, useQuickPreset, hxRequest, model);
		}
	}

	@GetMapping("/{id}")
	public String detail(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "tab", defaultValue = AdminClientViewSupport.TAB_SETTINGS) String tab,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		OAuth2Client client = this.support.getClientOrNotFound(realm, id);
		AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
		String activeTab = AdminClientViewSupport.normalizeTab(tab);

		this.support.populateDetailDefaults(model, layout, realm, client, AdminClientForm.fromClient(client), activeTab);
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
			@RequestHeader(name = AdminClientViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		OAuth2Client existing = this.support.getClientOrNotFound(realm, id);
		List<String> safeAuthMethods = authenticationMethods != null ? authenticationMethods : List.of();
		List<String> safeGrantTypes = grantTypes != null ? grantTypes : List.of();

		AdminClientForm existingForm = AdminClientForm.fromClient(existing);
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
				refreshTokenTtlSeconds,
				existingForm.applicationType(),
				existingForm.firstParty(),
				existingForm.description(),
				existingForm.allowedWebOriginsText(),
				existingForm.applicationLoginUri(),
				existingForm.nonVerifiableCallbackOverride(),
				existingForm.jwkSetUrl(),
				existingForm.tokenEndpointAuthSigningAlg(),
				existingForm.x509CertificateSubjectDn(),
				existingForm.iosTeamId(),
				existingForm.iosBundleId(),
				existingForm.androidPackageName(),
				existingForm.androidSha256FingerprintsText(),
				existingForm.loginExperience(),
				existingForm.allowAnyOrgM2m(),
				existingForm.showOrgPrompt(),
				existingForm.backchannelLogoutUri(),
				existingForm.backchannelLogoutSessionRequired()
		);

		try {
			OAuth2ClientSettings settings = AdminClientViewSupport.buildSettings(submittedForm, existing.claimTemplates());
			OAuth2Client updated = this.clientService.update(realm.id(), existing.id(), settings);
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.CLIENT_UPDATED, "CLIENT",
					updated.id().toString(), request, updated.clientId());
			String statusMessage = this.localizer.text("admin.clients.status.updated");
			if (AdminClientViewSupport.isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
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
			String errorMessage = this.support.resolveValidationError(ex);
			AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
			if (AdminClientViewSupport.isHtmxRequest(hxRequest)) {
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", existing);
				model.addAttribute("form", submittedForm);
				model.addAttribute("editErrorMessage", errorMessage);
				model.addAttribute("editStatusMessage", null);
				return "pages/admin/clients/editForm";
			}
			this.support.populateDetailDefaults(
					model, layout, realm, existing, submittedForm, AdminClientViewSupport.TAB_SETTINGS);
			model.addAttribute("editErrorMessage", errorMessage);
			return "pages/admin/clients/detail";
		}
	}

	@PostMapping("/{id}/settings")
	public String updateSettings(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "clientName", defaultValue = "") String clientName,
			@RequestParam(name = "description", defaultValue = "") String description,
			@RequestParam(name = "applicationType", defaultValue = "GENERIC") String applicationTypeRaw,
			@RequestParam(name = "firstParty", defaultValue = "true") boolean firstParty,
			@RequestParam(name = "loginExperience", defaultValue = "INDIVIDUALS") String loginExperienceRaw,
			@RequestParam(name = "showOrgPrompt", defaultValue = "false") boolean showOrgPrompt,
			@RequestParam(name = "nonVerifiableCallbackOverride", defaultValue = "inherit") String callbackOverrideRaw,
			@RequestParam(name = "grantTypes", required = false) List<String> grantTypes,
			@RequestParam(name = "scopes", defaultValue = "") String scopesText,
			@RequestParam(name = "requirePkce", defaultValue = "false") boolean requirePkce,
			@RequestParam(name = "requireConsent", defaultValue = "false") boolean requireConsent,
			@RequestParam(name = "includeGroupsClaim", defaultValue = "false") boolean includeGroupsClaim,
			@RequestParam(name = "accessTokenTtlSeconds", defaultValue = "") String accessTokenTtlSeconds,
			@RequestParam(name = "refreshTokenTtlSeconds", defaultValue = "") String refreshTokenTtlSeconds,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		OAuth2Client existing = this.support.getClientOrNotFound(realm, id);
		List<String> safeGrantTypes = grantTypes != null ? grantTypes : List.of();
		boolean effectiveRequireConsent = !firstParty || requireConsent;
		AdminClientForm submittedForm = new AdminClientForm(
				existing.clientId(),
				clientName.trim(),
				existing.isPublic(),
				existing.authenticationMethods(),
				safeGrantTypes,
				String.join("\n", existing.redirectUris()),
				String.join("\n", existing.postLogoutRedirectUris()),
				scopesText,
				requirePkce,
				effectiveRequireConsent,
				includeGroupsClaim,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds,
				applicationTypeRaw,
				firstParty,
				description,
				String.join("\n", existing.allowedWebOrigins()),
				existing.applicationLoginUri(),
				callbackOverrideRaw,
				existing.jwkSetUrl(),
				existing.tokenEndpointAuthSigningAlg(),
				existing.x509CertificateSubjectDn(),
				existing.iosTeamId(),
				existing.iosBundleId(),
				existing.androidPackageName(),
				existing.androidSha256Fingerprints(),
				loginExperienceRaw,
				existing.allowAnyOrgM2m(),
				showOrgPrompt,
				existing.backchannelLogoutUri(),
				existing.backchannelLogoutSessionRequired()
		);

		try {
			OAuth2ClientSettings settings = AdminClientViewSupport.buildSettings(submittedForm, existing.claimTemplates());
			OAuth2Client updated = this.clientService.update(realm.id(), existing.id(), settings);
			String details = updated.clientId();
			if (existing.firstParty() != updated.firstParty() || existing.requireConsent() != updated.requireConsent()) {
				details = updated.clientId() + " (firstParty=" + updated.firstParty()
						+ ", requireConsent=" + updated.requireConsent() + ")";
			}
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.CLIENT_UPDATED, "CLIENT",
					updated.id().toString(), request, details);
			redirectAttributes.addFlashAttribute("editStatusMessage", this.localizer.text("admin.clients.status.updated"));
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + updated.id() + "?tab=settings";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
			this.support.populateDetailDefaults(
					model, layout, realm, existing, submittedForm, AdminClientViewSupport.TAB_SETTINGS);
			model.addAttribute("editErrorMessage", this.support.resolveValidationError(ex));
			return "pages/admin/clients/detail";
		}
	}

	@PostMapping("/{id}/urls")
	public String updateUrls(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "redirectUris", defaultValue = "") String redirectUrisText,
			@RequestParam(name = "postLogoutRedirectUris", defaultValue = "") String postLogoutRedirectUrisText,
			@RequestParam(name = "backchannelLogoutUri", defaultValue = "") String backchannelLogoutUri,
			@RequestParam(name = "backchannelLogoutSessionRequired", defaultValue = "false") boolean backchannelLogoutSessionRequired,
			@RequestParam(name = "allowedWebOrigins", defaultValue = "") String allowedWebOriginsText,
			@RequestParam(name = "applicationLoginUri", defaultValue = "") String applicationLoginUri,
			@RequestParam(name = "iosTeamId", defaultValue = "") String iosTeamId,
			@RequestParam(name = "iosBundleId", defaultValue = "") String iosBundleId,
			@RequestParam(name = "androidPackageName", defaultValue = "") String androidPackageName,
			@RequestParam(name = "androidSha256Fingerprints", defaultValue = "") String androidSha256FingerprintsText,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		OAuth2Client existing = this.support.getClientOrNotFound(realm, id);
		AdminClientForm base = AdminClientForm.fromClient(existing);
		AdminClientForm submittedForm = new AdminClientForm(
				base.clientId(),
				base.clientName(),
				base.publicClient(),
				base.authenticationMethods(),
				base.grantTypes(),
				redirectUrisText,
				postLogoutRedirectUrisText,
				base.scopesText(),
				base.requirePkce(),
				base.requireConsent(),
				base.includeGroupsClaim(),
				base.accessTokenTtlSeconds(),
				base.refreshTokenTtlSeconds(),
				base.applicationType(),
				base.firstParty(),
				base.description(),
				allowedWebOriginsText,
				applicationLoginUri,
				base.nonVerifiableCallbackOverride(),
				base.jwkSetUrl(),
				base.tokenEndpointAuthSigningAlg(),
				base.x509CertificateSubjectDn(),
				iosTeamId,
				iosBundleId,
				androidPackageName,
				androidSha256FingerprintsText,
				base.loginExperience(),
				base.allowAnyOrgM2m(),
				base.showOrgPrompt(),
				backchannelLogoutUri,
				backchannelLogoutSessionRequired
		);

		try {
			OAuth2ClientSettings settings = AdminClientViewSupport.buildSettings(submittedForm, existing.claimTemplates());
			OAuth2Client updated = this.clientService.update(realm.id(), existing.id(), settings);
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.CLIENT_UPDATED, "CLIENT",
					updated.id().toString(), request, updated.clientId() + " (urls)");
			redirectAttributes.addFlashAttribute("urlsStatusMessage", this.localizer.text("admin.clients.status.urlsUpdated"));
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + updated.id() + "?tab=urls";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
			this.support.populateDetailDefaults(
					model, layout, realm, existing, submittedForm, AdminClientViewSupport.TAB_URLS);
			model.addAttribute("urlsErrorMessage", this.support.resolveValidationError(ex));
			return "pages/admin/clients/detail";
		}
	}

	@PostMapping("/{id}/status")
	public String setEnabled(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam("enabled") boolean enabled,
			@RequestParam(name = "view", defaultValue = "detail") String view,
			@RequestHeader(name = AdminClientViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		OAuth2Client existing = this.support.getClientOrNotFound(realm, id);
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
			if (AdminClientViewSupport.isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", updated);
				if ("row".equals(view)) {
					return "pages/admin/clients/row";
				}
				model.addAttribute("statusUpdateMessage", statusMessage);
				model.addAttribute("oobHeaderStatus", true);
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

	@DeleteMapping("/{id}")
	public String delete(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestHeader(name = AdminClientViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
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
			@RequestHeader(name = AdminClientViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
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
		Realm realm = this.support.getRealmOrNotFound(realmName);
		OAuth2Client existing = this.support.getClientOrNotFound(realm, id);
		try {
			this.clientService.delete(realm.id(), existing.id());
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.CLIENT_DELETED, "CLIENT",
					existing.id().toString(), request, existing.clientId());
			String redirectTarget = "/admin/realms/" + realm.name() + "/clients";
			if (AdminClientViewSupport.isHtmxRequest(hxRequest)) {
				response.setHeader(AdminClientViewSupport.HX_REDIRECT_HEADER, redirectTarget);
				AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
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

	private String renderCreateError(
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			AdminClientForm submittedForm,
			String errorMessage,
			boolean useQuickPreset,
			String hxRequest,
			Model model
	) {
		if (useQuickPreset) {
			if (AdminClientViewSupport.isHtmxRequest(hxRequest)) {
				this.support.populateCreateModalModel(
						model, realm, authentication, csrfToken, submittedForm, errorMessage);
				return "pages/admin/clients/createModalForm";
			}
			this.support.populateListModel(model, realm, "", 0, OAuth2ClientService.DEFAULT_PAGE_SIZE,
					authentication, csrfToken, submittedForm, errorMessage, true);
			return "pages/admin/clients/list";
		}
		this.support.populateCreateModel(model, realm, authentication, csrfToken, submittedForm, errorMessage);
		return AdminClientViewSupport.isHtmxRequest(hxRequest)
				? "pages/admin/clients/createForm"
				: "pages/admin/clients/create";
	}

}
