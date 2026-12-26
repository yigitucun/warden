package com.yigitucun.warden.admin.web;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.ClientConnectionValidationException;
import com.yigitucun.warden.client.application.ClientConnectionsView;
import com.yigitucun.warden.client.application.ClientConnectionsView.ClientIdentityProviderConnectionView;
import com.yigitucun.warden.client.application.OAuth2ClientAlreadyExistsException;
import com.yigitucun.warden.client.application.OAuth2ClientCredentialService;
import com.yigitucun.warden.client.application.OAuth2ClientCredentialService.CreatedClientSecret;
import com.yigitucun.warden.client.application.OAuth2ClientNotFoundException;
import com.yigitucun.warden.client.application.OAuth2ClientPage;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.domain.OAuth2ClientCredential;
import com.yigitucun.warden.client.domain.OAuth2ClientCredentialType;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.resourceserver.application.ClientApiAccessView;
import com.yigitucun.warden.resourceserver.application.ResourceServerService;
import com.yigitucun.warden.resourceserver.domain.ResourceServer;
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
import org.springframework.web.servlet.FlashMap;
import org.springframework.web.servlet.FlashMapManager;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import org.springframework.web.servlet.support.RequestContextUtils;

@Controller
@RequestMapping("/admin/realms/{realm}/clients")
public class AdminClientController {

	private static final String HX_REQUEST_HEADER = "HX-Request";
	private static final String HX_REDIRECT_HEADER = "HX-Redirect";
	private static final String TAB_SETTINGS = "settings";
	private static final String TAB_URLS = "urls";
	private static final String TAB_CREDENTIALS = "credentials";
	private static final String TAB_API_ACCESS = "api-access";
	private static final String TAB_CONNECTIONS = "connections";

	private final RealmService realmService;
	private final OAuth2ClientService clientService;
	private final OAuth2ClientCredentialService credentialService;
	private final ResourceServerService resourceServerService;
	private final ClientConnectionService clientConnectionService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminClientController(
			RealmService realmService,
			OAuth2ClientService clientService,
			OAuth2ClientCredentialService credentialService,
			ResourceServerService resourceServerService,
			ClientConnectionService clientConnectionService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.clientService = clientService;
		this.credentialService = credentialService;
		this.resourceServerService = resourceServerService;
		this.clientConnectionService = clientConnectionService;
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
			@RequestParam(name = "create", defaultValue = "false") boolean openCreateModal,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		populateListModel(model, realm, query, page, size, authentication, csrfToken,
				AdminClientForm.modalDefaults(), null, openCreateModal);
		return "pages/admin/clients/list";
	}

	@GetMapping("/new")
	public String createForm(@PathVariable("realm") String realmName) {
		Realm realm = getRealmOrNotFound(realmName);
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
			List<String> resolvedAuthMethods = resolveCreateAuthMethods(clientType, authenticationMethod, authenticationMethods);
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
					: buildSettings(submittedForm);
			OAuth2ClientWithSecret created = this.clientService.create(realm.id(), trimmedClientId, settings);
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.CLIENT_CREATED, "CLIENT", created.client().id().toString(), request, created.client().clientId());
			String redirectTarget = "/admin/realms/" + realm.name() + "/clients/" + created.client().id();

			if (isHtmxRequest(hxRequest)) {
				if (created.rawClientSecret() != null) {
					saveOneTimeSecretFlash(request, response, redirectTarget, created.rawClientSecret());
				}
				response.setHeader(HX_REDIRECT_HEADER, redirectTarget);
				if (useQuickPreset) {
					populateCreateModalModel(model, realm, authentication, csrfToken, AdminClientForm.modalDefaults(), null);
					return "pages/admin/clients/createModalForm";
				}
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
			if (useQuickPreset) {
				if (isHtmxRequest(hxRequest)) {
					populateCreateModalModel(model, realm, authentication, csrfToken, submittedForm, errorMessage);
					return "pages/admin/clients/createModalForm";
				}
				populateListModel(model, realm, "", 0, OAuth2ClientService.DEFAULT_PAGE_SIZE,
						authentication, csrfToken, submittedForm, errorMessage, true);
				return "pages/admin/clients/list";
			}
			populateCreateModel(model, realm, authentication, csrfToken, submittedForm, errorMessage);
			return isHtmxRequest(hxRequest) ? "pages/admin/clients/createForm" : "pages/admin/clients/create";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveValidationError(ex);
			if (useQuickPreset) {
				if (isHtmxRequest(hxRequest)) {
					populateCreateModalModel(model, realm, authentication, csrfToken, submittedForm, errorMessage);
					return "pages/admin/clients/createModalForm";
				}
				populateListModel(model, realm, "", 0, OAuth2ClientService.DEFAULT_PAGE_SIZE,
						authentication, csrfToken, submittedForm, errorMessage, true);
				return "pages/admin/clients/list";
			}
			populateCreateModel(model, realm, authentication, csrfToken, submittedForm, errorMessage);
			return isHtmxRequest(hxRequest) ? "pages/admin/clients/createForm" : "pages/admin/clients/create";
		}
	}

	@GetMapping("/{id}")
	public String detail(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "tab", defaultValue = TAB_SETTINGS) String tab,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		OAuth2Client client = getClientOrNotFound(realm, id);
		AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);
		String activeTab = normalizeTab(tab);

		populateDetailDefaults(model, layout, realm, client, AdminClientForm.fromClient(client), activeTab);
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
				existingForm.showOrgPrompt()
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
			populateDetailDefaults(model, layout, realm, existing, submittedForm, TAB_SETTINGS);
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
		Realm realm = getRealmOrNotFound(realmName);
		OAuth2Client existing = getClientOrNotFound(realm, id);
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
				showOrgPrompt
		);

		try {
			OAuth2ClientSettings settings = buildSettings(submittedForm);
			OAuth2Client updated = this.clientService.update(realm.id(), existing.id(), settings);
			String details = updated.clientId();
			if (existing.firstParty() != updated.firstParty() || existing.requireConsent() != updated.requireConsent()) {
				details = updated.clientId() + " (firstParty=" + updated.firstParty()
						+ ", requireConsent=" + updated.requireConsent() + ")";
			}
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.CLIENT_UPDATED, "CLIENT", updated.id().toString(), request, details);
			redirectAttributes.addFlashAttribute("editStatusMessage", this.localizer.text("admin.clients.status.updated"));
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + updated.id() + "?tab=settings";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);
			populateDetailDefaults(model, layout, realm, existing, submittedForm, TAB_SETTINGS);
			model.addAttribute("editErrorMessage", resolveValidationError(ex));
			return "pages/admin/clients/detail";
		}
	}

	@PostMapping("/{id}/urls")
	public String updateUrls(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "redirectUris", defaultValue = "") String redirectUrisText,
			@RequestParam(name = "postLogoutRedirectUris", defaultValue = "") String postLogoutRedirectUrisText,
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
		Realm realm = getRealmOrNotFound(realmName);
		OAuth2Client existing = getClientOrNotFound(realm, id);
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
				base.showOrgPrompt()
		);

		try {
			OAuth2ClientSettings settings = buildSettings(submittedForm);
			OAuth2Client updated = this.clientService.update(realm.id(), existing.id(), settings);
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.CLIENT_UPDATED, "CLIENT", updated.id().toString(), request,
					updated.clientId() + " (urls)");
			redirectAttributes.addFlashAttribute("urlsStatusMessage", this.localizer.text("admin.clients.status.urlsUpdated"));
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + updated.id() + "?tab=urls";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);
			populateDetailDefaults(model, layout, realm, existing, submittedForm, TAB_URLS);
			model.addAttribute("urlsErrorMessage", resolveValidationError(ex));
			return "pages/admin/clients/detail";
		}
	}

	@PostMapping("/{id}/credentials/auth-method")
	public String updateAuthMethod(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "authenticationMethod", defaultValue = "") String authenticationMethod,
			@RequestParam(name = "jwkSetUrl", defaultValue = "") String jwkSetUrl,
			@RequestParam(name = "tokenEndpointAuthSigningAlg", defaultValue = "RS256") String signingAlg,
			@RequestParam(name = "x509CertificateSubjectDn", defaultValue = "") String x509SubjectDn,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		OAuth2Client existing = getClientOrNotFound(realm, id);
		String normalizedMethod = authenticationMethod.trim().toLowerCase(Locale.ROOT);
		try {
			OAuth2ClientWithSecret result = this.clientService.updateAuthenticationMethod(
					realm.id(),
					existing.id(),
					List.of(normalizedMethod),
					jwkSetUrl,
					signingAlg,
					x509SubjectDn,
					actorName(authentication)
			);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.CLIENT_UPDATED,
					"CLIENT",
					result.client().id().toString(),
					request,
					result.client().clientId() + " (auth_method=" + normalizedMethod + ")"
			);
			if (result.rawClientSecret() != null) {
				redirectAttributes.addFlashAttribute("generatedClientSecret", result.rawClientSecret());
			}
			redirectAttributes.addFlashAttribute(
					"authMethodStatusMessage", this.localizer.text("admin.clients.status.authMethodUpdated"));
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + existing.id() + "?tab=credentials";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);
			AdminClientForm existingForm = AdminClientForm.fromClient(existing);
			AdminClientForm submittedForm = new AdminClientForm(
					existingForm.clientId(),
					existingForm.clientName(),
					OAuth2ClientService.AUTH_METHOD_NONE.equals(normalizedMethod),
					List.of(normalizedMethod),
					existingForm.grantTypes(),
					existingForm.redirectUrisText(),
					existingForm.postLogoutRedirectUrisText(),
					existingForm.scopesText(),
					existingForm.requirePkce(),
					existingForm.requireConsent(),
					existingForm.includeGroupsClaim(),
					existingForm.accessTokenTtlSeconds(),
					existingForm.refreshTokenTtlSeconds(),
					existingForm.applicationType(),
					existingForm.firstParty(),
					existingForm.description(),
					existingForm.allowedWebOriginsText(),
					existingForm.applicationLoginUri(),
					existingForm.nonVerifiableCallbackOverride(),
					jwkSetUrl,
					signingAlg,
					x509SubjectDn,
					existingForm.iosTeamId(),
					existingForm.iosBundleId(),
					existingForm.androidPackageName(),
					existingForm.androidSha256FingerprintsText(),
					existingForm.loginExperience(),
					existingForm.allowAnyOrgM2m(),
					existingForm.showOrgPrompt()
			);
			populateDetailDefaults(model, layout, realm, existing, submittedForm, TAB_CREDENTIALS);
			model.addAttribute("authMethodErrorMessage", resolveValidationError(ex));
			return "pages/admin/clients/detail";
		}
	}

	@PostMapping("/{id}/credentials/secrets")
	public String createSecret(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "label", defaultValue = "") String label,
			@RequestParam(name = "ttlPreset", defaultValue = "never") String ttlPreset,
			@RequestParam(name = "keepExisting", defaultValue = "false") boolean keepExisting,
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
			CreatedClientSecret created = this.credentialService.createSecret(
					realm.id(), existing.id(), label, ttlPreset, keepExisting, actorName(authentication));
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					keepExisting ? AuditAction.CLIENT_SECRET_CREATED : AuditAction.CLIENT_SECRET_ROTATED,
					"CLIENT",
					existing.id().toString(),
					request,
					existing.clientId() + " (credential=" + created.credential().id() + ", ttl=" + ttlPreset + ")"
			);
			redirectAttributes.addFlashAttribute("generatedClientSecret", created.rawSecret());
			redirectAttributes.addFlashAttribute(
					"secretStatusMessage", this.localizer.text("admin.clients.status.secretRotated"));
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + existing.id() + "?tab=credentials";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);
			populateDetailDefaults(model, layout, realm, existing, AdminClientForm.fromClient(existing), TAB_CREDENTIALS);
			model.addAttribute("secretErrorMessage", resolveValidationError(ex));
			model.addAttribute("openRotateSecretModal", true);
			return "pages/admin/clients/detail";
		}
	}

	@PostMapping("/{id}/credentials/keys")
	public String addKeyOrCertCredential(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "credentialType", defaultValue = "PUBLIC_KEY_JWK") String credentialTypeRaw,
			@RequestParam(name = "label", defaultValue = "") String label,
			@RequestParam(name = "publicJwkJson", defaultValue = "") String publicJwkJson,
			@RequestParam(name = "ttlPreset", defaultValue = "never") String ttlPreset,
			@RequestParam(name = "certPem", defaultValue = "") String certPem,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		OAuth2Client existing = getClientOrNotFound(realm, id);
		String normalizedType = credentialTypeRaw.trim().toUpperCase(Locale.ROOT);
		try {
			OAuth2ClientCredential saved;
			if (OAuth2ClientCredentialType.X509_CERT.name().equals(normalizedType)) {
				saved = this.credentialService.addX509Certificate(
						realm.id(), existing.id(), label, certPem, actorName(authentication));
			}
			else {
				saved = this.credentialService.addPublicJwk(
						realm.id(), existing.id(), label, publicJwkJson, ttlPreset, actorName(authentication));
			}
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.CLIENT_CREDENTIAL_ADDED,
					"CLIENT",
					existing.id().toString(),
					request,
					existing.clientId() + " (type=" + saved.credentialType().name() + ", id=" + saved.id() + ")"
			);
			redirectAttributes.addFlashAttribute(
					"credentialStatusMessage", this.localizer.text("admin.clients.status.credentialAdded"));
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + existing.id() + "?tab=credentials";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);
			populateDetailDefaults(model, layout, realm, existing, AdminClientForm.fromClient(existing), TAB_CREDENTIALS);
			model.addAttribute("credentialErrorMessage", resolveValidationError(ex));
			model.addAttribute("openAddCredentialModal", true);
			model.addAttribute("credentialFormType", normalizedType);
			return "pages/admin/clients/detail";
		}
	}

	@PostMapping("/{id}/credentials/{credId}/revoke")
	public String revokeCredential(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@PathVariable("credId") UUID credId,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		OAuth2Client existing = getClientOrNotFound(realm, id);
		try {
			OAuth2ClientCredential revoked = this.credentialService.revokeCredential(realm.id(), existing.id(), credId);
			AuditAction action = revoked.credentialType() == OAuth2ClientCredentialType.CLIENT_SECRET
					? AuditAction.CLIENT_SECRET_REVOKED
					: AuditAction.CLIENT_CREDENTIAL_REVOKED;
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					action,
					"CLIENT",
					existing.id().toString(),
					request,
					existing.clientId() + " (type=" + revoked.credentialType().name() + ", id=" + revoked.id() + ")"
			);
			redirectAttributes.addFlashAttribute(
					"credentialStatusMessage", this.localizer.text("admin.clients.status.credentialRevoked"));
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + existing.id() + "?tab=credentials";
		}
		catch (IllegalArgumentException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Credential not found: " + credId, ex);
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
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + rotated.client().id() + "?tab=credentials";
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
			populateDetailDefaults(model, layout, realm, existing, AdminClientForm.fromClient(existing), TAB_CREDENTIALS);
			model.addAttribute("secretErrorMessage", errorMessage);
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

	@PostMapping("/{id}/api-access/{resourceServerId}")
	public String updateApiAccess(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@PathVariable("resourceServerId") UUID resourceServerId,
			@RequestParam(name = "userDelegatedEnabled", defaultValue = "false") boolean userDelegatedEnabled,
			@RequestParam(name = "userDelegatedScopes", required = false) List<String> userDelegatedScopes,
			@RequestParam(name = "clientM2mEnabled", defaultValue = "false") boolean clientM2mEnabled,
			@RequestParam(name = "clientM2mScopes", required = false) List<String> clientM2mScopes,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		OAuth2Client client = getClientOrNotFound(realm, id);
		ResourceServer server = this.resourceServerService.findById(realm.id(), resourceServerId)
				.orElseThrow(() -> new ResponseStatusException(
						HttpStatus.NOT_FOUND, "Resource server not found: " + resourceServerId));
		AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);

		try {
			this.resourceServerService.updateClientApiAccess(
					realm.id(),
					client.id(),
					server.id(),
					userDelegatedEnabled,
					userDelegatedScopes,
					clientM2mEnabled,
					clientM2mScopes
			);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.CLIENT_API_ACCESS_UPDATED,
					"CLIENT",
					client.id().toString(),
					request,
					client.clientId() + " -> " + server.identifier()
			);
			String statusMessage = this.localizer.text("admin.clients.apiAccess.status.updated", server.name());
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				List<ClientApiAccessView> apiAccessViews =
						this.resourceServerService.findClientApiAccessViews(realm.id(), client.id());
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", client);
				model.addAttribute("apiAccessViews", apiAccessViews);
				model.addAttribute("apiAccessErrorMessage", null);
				model.addAttribute("openApiAccessModalId", null);
				return "pages/admin/clients/apiAccessTab";
			}
			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + client.id() + "?tab=" + TAB_API_ACCESS;
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveApiAccessValidationError(ex);
			List<ClientApiAccessView> apiAccessViews =
					this.resourceServerService.findClientApiAccessViews(realm.id(), client.id());
			if (isHtmxRequest(hxRequest)) {
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", client);
				model.addAttribute("apiAccessViews", apiAccessViews);
				model.addAttribute("apiAccessErrorMessage", errorMessage);
				model.addAttribute("openApiAccessModalId", server.id().toString());
				return "pages/admin/clients/apiAccessTab";
			}
			populateDetailDefaults(model, layout, realm, client, AdminClientForm.fromClient(client), TAB_API_ACCESS);
			model.addAttribute("apiAccessViews", apiAccessViews);
			model.addAttribute("apiAccessErrorMessage", errorMessage);
			model.addAttribute("openApiAccessModalId", server.id().toString());
			return "pages/admin/clients/detail";
		}
	}

	private String resolveApiAccessValidationError(IllegalArgumentException ex) {
		String lower = ex.getMessage() != null ? ex.getMessage().toLowerCase(Locale.ROOT) : "";
		if (lower.contains("authorization_code")) {
			return this.localizer.text("admin.clients.apiAccess.error.userDelegatedUnsupported");
		}
		if (lower.contains("client_credentials")) {
			return this.localizer.text("admin.clients.apiAccess.error.m2mUnsupported");
		}
		if (lower.contains("not defined on resource server")) {
			return this.localizer.text("admin.clients.apiAccess.error.unknownScope");
		}
		return this.localizer.text("admin.clients.apiAccess.error.validationFailed");
	}

	@PostMapping("/{id}/connections")
	public String updateConnections(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "passwordEnabled", defaultValue = "false") boolean passwordEnabled,
			@RequestParam(name = "passkeyEnabled", defaultValue = "false") boolean passkeyEnabled,
			@RequestParam(name = "passkeyEditable", defaultValue = "false") boolean passkeyEditable,
			@RequestParam(name = "enabledIdpIds", required = false) List<UUID> enabledIdpIds,
			@RequestParam(name = "submittedIdpIds", required = false) List<UUID> submittedIdpIds,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		OAuth2Client client = getClientOrNotFound(realm, id);
		AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);

		ClientConnectionsView currentView =
				this.clientConnectionService.getClientConnectionsView(realm.id(), client.id());
		boolean effectivePasskeySetting = passkeyEditable ? passkeyEnabled : currentView.passkeyClientEnabled();

		Set<UUID> enabledSet = enabledIdpIds != null ? new HashSet<>(enabledIdpIds) : Set.of();
		Map<UUID, Boolean> idpOverrides = new LinkedHashMap<>();
		if (submittedIdpIds != null) {
			for (UUID submittedId : submittedIdpIds) {
				idpOverrides.put(submittedId, enabledSet.contains(submittedId));
			}
		}
		else {
			for (ClientIdentityProviderConnectionView idpView : currentView.identityProviders()) {
				if (idpView.realmEnabled()) {
					idpOverrides.put(idpView.provider().id(), enabledSet.contains(idpView.provider().id()));
				}
			}
		}
		for (UUID enabledId : enabledSet) {
			idpOverrides.putIfAbsent(enabledId, Boolean.TRUE);
		}

		try {
			ClientConnectionsView updatedView = this.clientConnectionService.updateConnections(
					realm.id(),
					client.id(),
					passwordEnabled,
					effectivePasskeySetting,
					idpOverrides,
					false
			);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.CLIENT_CONNECTIONS_UPDATED,
					"CLIENT",
					client.id().toString(),
					request,
					client.clientId()
			);
			String statusMessage = this.localizer.text("admin.clients.connections.status.updated");
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", client);
				model.addAttribute("connectionsView", updatedView);
				model.addAttribute("connectionsErrorMessage", null);
				model.addAttribute("connectionsStatusMessage", statusMessage);
				return "pages/admin/clients/connectionsTab";
			}
			redirectAttributes.addFlashAttribute("connectionsStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + client.id() + "?tab=" + TAB_CONNECTIONS;
		}
		catch (ClientConnectionValidationException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveConnectionsValidationError(ex);
			ClientConnectionsView submittedView = rebuildSubmittedConnectionsView(
					currentView, realm, passwordEnabled, effectivePasskeySetting, idpOverrides);
			if (isHtmxRequest(hxRequest)) {
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", client);
				model.addAttribute("connectionsView", submittedView);
				model.addAttribute("connectionsErrorMessage", errorMessage);
				model.addAttribute("connectionsStatusMessage", null);
				return "pages/admin/clients/connectionsTab";
			}
			populateDetailDefaults(model, layout, realm, client, AdminClientForm.fromClient(client), TAB_CONNECTIONS);
			model.addAttribute("connectionsView", submittedView);
			model.addAttribute("connectionsErrorMessage", errorMessage);
			model.addAttribute("connectionsStatusMessage", null);
			return "pages/admin/clients/detail";
		}
	}

	private ClientConnectionsView rebuildSubmittedConnectionsView(
			ClientConnectionsView current,
			Realm realm,
			boolean passwordEnabled,
			boolean passkeyEnabled,
			Map<UUID, Boolean> idpOverrides
	) {
		List<ClientIdentityProviderConnectionView> idpViews = new ArrayList<>(current.identityProviders().size());
		for (ClientIdentityProviderConnectionView idpView : current.identityProviders()) {
			UUID idpId = idpView.provider().id();
			boolean clientEnabled = idpOverrides.containsKey(idpId)
					? Boolean.TRUE.equals(idpOverrides.get(idpId))
					: idpView.clientEnabled();
			idpViews.add(new ClientIdentityProviderConnectionView(
					idpView.provider(),
					idpView.realmEnabled(),
					clientEnabled,
					idpView.realmEnabled() && clientEnabled
			));
		}
		return new ClientConnectionsView(
				current.client(),
				true,
				passwordEnabled,
				passwordEnabled,
				realm.passkeysEnabled(),
				passkeyEnabled,
				realm.passkeysEnabled() && passkeyEnabled,
				idpViews
		);
	}

	private String resolveConnectionsValidationError(ClientConnectionValidationException ex) {
		return switch (ex.getErrorCode()) {
			case ZERO_EFFECTIVE_CONNECTIONS -> this.localizer.text("admin.clients.connections.error.atLeastOneRequired");
			case UNKNOWN_IDENTITY_PROVIDER -> this.localizer.text("admin.clients.connections.error.invalidIdp");
			case INVALID_INPUT -> this.localizer.text("admin.clients.connections.error.validationFailed");
		};
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private OAuth2Client getClientOrNotFound(Realm realm, UUID id) {
		return this.clientService.findById(realm.id(), id)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Client not found: " + id));
	}

	private void populateListModel(
			Model model,
			Realm realm,
			String query,
			int page,
			int size,
			Authentication authentication,
			CsrfToken csrfToken,
			AdminClientForm createForm,
			String createErrorMessage,
			boolean openCreateModal
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);
		String trimmedQuery = query != null ? query.trim() : "";
		OAuth2ClientPage clientPage = this.clientService.findPageByRealm(realm.id(), trimmedQuery, page, size);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("clientPage", clientPage);
		model.addAttribute("searchQuery", trimmedQuery);
		model.addAttribute("createForm", createForm);
		model.addAttribute("createErrorMessage", createErrorMessage);
		model.addAttribute("openCreateModal", openCreateModal);
	}

	private void populateCreateModalModel(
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
		model.addAttribute("createErrorMessage", errorMessage);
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

	private void populateDetailDefaults(
			Model model,
			AdminLayoutModel layout,
			Realm realm,
			OAuth2Client client,
			AdminClientForm form,
			String activeTab
	) {
		List<OAuth2ClientCredential> allCredentials = this.credentialService.findAllForClient(realm.id(), client.id());
		List<OAuth2ClientCredential> secretCredentials = allCredentials.stream()
				.filter(c -> c.credentialType() == OAuth2ClientCredentialType.CLIENT_SECRET)
				.toList();
		List<OAuth2ClientCredential> keyCertCredentials = allCredentials.stream()
				.filter(c -> c.credentialType() == OAuth2ClientCredentialType.PUBLIC_KEY_JWK
						|| c.credentialType() == OAuth2ClientCredentialType.X509_CERT)
				.toList();
		long activeKeyCertCount = this.credentialService.countActiveKeyOrCertCredentials(realm.id(), client.id());

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("client", client);
		model.addAttribute("form", form);
		model.addAttribute("activeTab", activeTab);
		model.addAttribute("secretCredentials", secretCredentials);
		model.addAttribute("keyCertCredentials", keyCertCredentials);
		model.addAttribute("activeKeyCertCount", activeKeyCertCount);
		model.addAttribute("maxKeyCertCredentials", OAuth2ClientCredentialService.MAX_ACTIVE_KEY_OR_CERT_CREDENTIALS);
		if (!model.containsAttribute("apiAccessViews")) {
			model.addAttribute("apiAccessViews",
					TAB_API_ACCESS.equals(activeTab)
							? this.resourceServerService.findClientApiAccessViews(realm.id(), client.id())
							: List.of());
		}
		if (!model.containsAttribute("apiAccessErrorMessage")) {
			model.addAttribute("apiAccessErrorMessage", null);
		}
		if (!model.containsAttribute("openApiAccessModalId")) {
			model.addAttribute("openApiAccessModalId", null);
		}
		if (!model.containsAttribute("connectionsView")) {
			model.addAttribute("connectionsView",
					TAB_CONNECTIONS.equals(activeTab)
							? this.clientConnectionService.getClientConnectionsView(realm.id(), client.id())
							: null);
		}
		if (!model.containsAttribute("connectionsErrorMessage")) {
			model.addAttribute("connectionsErrorMessage", null);
		}
		if (!model.containsAttribute("connectionsStatusMessage")) {
			model.addAttribute("connectionsStatusMessage", null);
		}
		if (!model.containsAttribute("generatedClientSecret")) {
			model.addAttribute("generatedClientSecret", null);
		}
		if (!model.containsAttribute("editErrorMessage")) {
			model.addAttribute("editErrorMessage", null);
		}
		if (!model.containsAttribute("editStatusMessage")) {
			model.addAttribute("editStatusMessage", null);
		}
		if (!model.containsAttribute("urlsErrorMessage")) {
			model.addAttribute("urlsErrorMessage", null);
		}
		if (!model.containsAttribute("urlsStatusMessage")) {
			model.addAttribute("urlsStatusMessage", null);
		}
		if (!model.containsAttribute("authMethodErrorMessage")) {
			model.addAttribute("authMethodErrorMessage", null);
		}
		if (!model.containsAttribute("authMethodStatusMessage")) {
			model.addAttribute("authMethodStatusMessage", null);
		}
		if (!model.containsAttribute("secretErrorMessage")) {
			model.addAttribute("secretErrorMessage", null);
		}
		if (!model.containsAttribute("secretStatusMessage")) {
			model.addAttribute("secretStatusMessage", null);
		}
		if (!model.containsAttribute("credentialErrorMessage")) {
			model.addAttribute("credentialErrorMessage", null);
		}
		if (!model.containsAttribute("credentialStatusMessage")) {
			model.addAttribute("credentialStatusMessage", null);
		}
		if (!model.containsAttribute("statusUpdateMessage")) {
			model.addAttribute("statusUpdateMessage", null);
		}
		if (!model.containsAttribute("deleteErrorMessage")) {
			model.addAttribute("deleteErrorMessage", null);
		}
		if (!model.containsAttribute("openAddCredentialModal")) {
			model.addAttribute("openAddCredentialModal", false);
		}
		if (!model.containsAttribute("openRotateSecretModal")) {
			model.addAttribute("openRotateSecretModal", false);
		}
		if (!model.containsAttribute("credentialFormType")) {
			model.addAttribute("credentialFormType",
					client.usesSelfSignedTlsClientAuth() ? OAuth2ClientCredentialType.X509_CERT.name() : OAuth2ClientCredentialType.PUBLIC_KEY_JWK.name());
		}
	}

	private static String normalizeTab(String raw) {
		if (raw == null || raw.isBlank()) {
			return TAB_SETTINGS;
		}
		return switch (raw.trim().toLowerCase(Locale.ROOT)) {
			case TAB_URLS -> TAB_URLS;
			case TAB_CREDENTIALS -> TAB_CREDENTIALS;
			case TAB_API_ACCESS -> TAB_API_ACCESS;
			case TAB_CONNECTIONS -> TAB_CONNECTIONS;
			default -> TAB_SETTINGS;
		};
	}

	private static String actorName(Authentication authentication) {
		return authentication != null ? authentication.getName() : "admin";
	}

	private static List<String> resolveCreateAuthMethods(
			String clientType,
			String authenticationMethod,
			List<String> authenticationMethods
	) {
		if (authenticationMethod != null && !authenticationMethod.isBlank()) {
			return List.of(authenticationMethod.trim());
		}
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
		boolean usesPrivateKeyJwt = form.authenticationMethods().contains(OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT);
		boolean usesTlsClientAuth = form.authenticationMethods().contains(OAuth2ClientService.AUTH_METHOD_TLS_CLIENT_AUTH);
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
				refreshTtl,
				OAuth2ApplicationType.parse(form.applicationType()),
				form.firstParty(),
				form.description(),
				parseLines(form.allowedWebOriginsText()),
				form.applicationLoginUri(),
				form.parseNonVerifiableCallbackOverride(),
				usesPrivateKeyJwt ? form.jwkSetUrl() : null,
				usesPrivateKeyJwt ? form.tokenEndpointAuthSigningAlg() : null,
				usesTlsClientAuth ? form.x509CertificateSubjectDn() : null,
				form.iosTeamId(),
				form.iosBundleId(),
				form.androidPackageName(),
				form.androidSha256FingerprintsText(),
				ClientLoginExperience.parse(form.loginExperience()),
				form.allowAnyOrgM2m(),
				form.showOrgPrompt()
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
		String message = ex.getMessage() != null ? ex.getMessage() : "";
		String lower = message.toLowerCase(Locale.ROOT);
		if (lower.contains("client id must not be blank")) {
			return this.localizer.text("admin.clients.error.clientIdRequired");
		}
		if (lower.contains("client id")) {
			return this.localizer.text("admin.clients.error.clientIdInvalid");
		}
		if (lower.contains("client name")) {
			return this.localizer.text("admin.clients.error.clientNameRequired");
		}
		if (lower.contains("unsupported application type")) {
			return this.localizer.text("admin.clients.error.applicationTypeInvalid");
		}
		if (lower.contains("description")) {
			return this.localizer.text("admin.clients.error.descriptionTooLong");
		}
		if (lower.contains("switch a public client")) {
			return this.localizer.text("admin.clients.error.publicToConfidential");
		}
		if (lower.contains("cannot be combined")) {
			return this.localizer.text("admin.clients.error.authMethodConflict");
		}
		if (lower.contains("authentication method")) {
			return this.localizer.text("admin.clients.error.authMethodRequired");
		}
		if (lower.contains("client_credentials")) {
			return this.localizer.text("admin.clients.error.publicClientCredentials");
		}
		if (lower.contains("grant type")) {
			return this.localizer.text("admin.clients.error.grantTypeRequired");
		}
		if (lower.contains("pkce")) {
			return this.localizer.text("admin.clients.error.publicRequiresPkce");
		}
		if (lower.contains("at least one redirect uri")) {
			return this.localizer.text("admin.clients.error.redirectUriRequired");
		}
		if (lower.contains("redirect uri")) {
			return this.localizer.text("admin.clients.error.redirectUriInvalid");
		}
		if (lower.contains("allowed web origin")) {
			return this.localizer.text("admin.clients.error.allowedOriginInvalid");
		}
		if (lower.contains("application login uri")) {
			return this.localizer.text("admin.clients.error.applicationLoginUriInvalid");
		}
		if (lower.contains("jwk_set_url")) {
			return this.localizer.text("admin.clients.error.jwkSetUrlInvalid");
		}
		if (lower.contains("signing algorithm")) {
			return this.localizer.text("admin.clients.error.signingAlgInvalid");
		}
		if (lower.contains("subject dn")) {
			return this.localizer.text("admin.clients.error.subjectDnInvalid");
		}
		if (lower.contains("ios team id")) {
			return this.localizer.text("admin.clients.error.iosTeamIdInvalid");
		}
		if (lower.contains("ios bundle id")) {
			return this.localizer.text("admin.clients.error.iosBundleIdInvalid");
		}
		if (lower.contains("android package name")) {
			return this.localizer.text("admin.clients.error.androidPackageNameInvalid");
		}
		if (lower.contains("exceed 20 entries")) {
			return this.localizer.text("admin.clients.error.androidFingerprintsTooMany");
		}
		if (lower.contains("android sha-256 fingerprint")) {
			return this.localizer.text("admin.clients.error.androidFingerprintInvalid");
		}
		if (lower.contains("private jwk") || lower.contains("private keys are forbidden")) {
			return this.localizer.text("admin.clients.error.privateKeyForbidden");
		}
		if (lower.contains("maximum of 4")) {
			return this.localizer.text("admin.clients.error.maxCredentialsReached");
		}
		if (lower.contains("already exists") && (lower.contains("kid") || lower.contains("thumbprint"))) {
			return this.localizer.text("admin.clients.error.credentialDuplicate");
		}
		if (lower.contains("expired")) {
			return this.localizer.text("admin.clients.error.certExpired");
		}
		if (lower.contains("public jwk") || lower.contains("rsa") || lower.contains("ec curve")) {
			return this.localizer.text("admin.clients.error.jwkInvalid");
		}
		if (lower.contains("x.509 certificate")) {
			return this.localizer.text("admin.clients.error.certInvalid");
		}
		if (lower.contains("scope")) {
			return this.localizer.text("admin.clients.error.scopeInvalid");
		}
		if (lower.contains("ttl")) {
			return this.localizer.text("admin.clients.error.ttlInvalid");
		}
		if (lower.contains("public client")) {
			return this.localizer.text("admin.clients.error.publicNoSecret");
		}
		return this.localizer.text("admin.clients.error.validationFailed");
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
