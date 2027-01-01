package com.yigitucun.warden.organization.web;

import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.application.ClientKeyResolver;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService;
import com.yigitucun.warden.organization.application.OrganizationDomainLookup;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.application.OrganizationPrincipalResolver;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.web.SafeRedirectValidator;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class OrganizationDiscoveryController {

	private static final String VIEW_NAME = "pages/login_org_discovery";
	private static final String SAVED_REQUEST_ATTRIBUTE = "SPRING_SECURITY_SAVED_REQUEST";
	private static final String ERROR_KEY = "login.org.error.notFoundOrUnavailable";
	private static final String DEFAULT_ERROR_MESSAGE = "Organization not found or unavailable for this application.";
	private static final int MAX_IDENTIFIER_ECHO_LENGTH = 254;

	private final OrganizationLookup organizationLookup;
	private final OrganizationDomainLookup organizationDomainLookup;
	private final OrganizationAuthContextService organizationAuthContextService;
	private final OAuth2ClientService clientService;
	private final OrganizationPrincipalResolver principalResolver;
	private final @Nullable MessageSource messageSource;

	@Autowired
	public OrganizationDiscoveryController(
			OrganizationLookup organizationLookup,
			OrganizationDomainLookup organizationDomainLookup,
			OrganizationAuthContextService organizationAuthContextService,
			OAuth2ClientService clientService,
			OrganizationPrincipalResolver principalResolver,
			MessageSource messageSource
	) {
		this.organizationLookup = organizationLookup;
		this.organizationDomainLookup = organizationDomainLookup;
		this.organizationAuthContextService = organizationAuthContextService;
		this.clientService = clientService;
		this.principalResolver = principalResolver;
		this.messageSource = messageSource;
	}

	@GetMapping("/realms/{realm}/login/organization")
	public String showDiscovery(
			@RequestParam(name = "error", required = false) String error,
			CsrfToken csrfToken,
			HttpServletRequest request,
			Model model
	) {
		Realm realm = RealmContext.current();
		OAuth2Client pendingClient = resolvePendingClient(realm, request);
		String errorMessage = ("organization".equals(error) || "organization_access_denied".equals(error))
				? resolveGenericError()
				: null;
		populateModel(model, realm, pendingClient, csrfToken, errorMessage, "");
		return VIEW_NAME;
	}

	@PostMapping("/realms/{realm}/login/organization")
	public String submitDiscovery(
			@RequestParam(name = "identifier", required = false) String identifier,
			CsrfToken csrfToken,
			HttpServletRequest request,
			Model model
	) {
		Realm realm = RealmContext.current();
		OAuth2Client pendingClient = resolvePendingClient(realm, request);
		String trimmed = identifier == null ? "" : identifier.trim();
		String echoIdentifier = trimmed.length() > MAX_IDENTIFIER_ECHO_LENGTH
				? trimmed.substring(0, MAX_IDENTIFIER_ECHO_LENGTH)
				: trimmed;

		if (trimmed.isEmpty() || (pendingClient != null
				&& pendingClient.loginExperience() == ClientLoginExperience.INDIVIDUALS)) {
			populateModel(model, realm, pendingClient, csrfToken, resolveGenericError(), echoIdentifier);
			return VIEW_NAME;
		}

		Optional<Organization> orgOpt = trimmed.indexOf('@') >= 0
				? this.organizationDomainLookup.discoverByEmail(realm.id(), trimmed)
				: this.organizationLookup.findByIdentifier(realm.id(), trimmed);

		if (orgOpt.isEmpty()) {
			populateModel(model, realm, pendingClient, csrfToken, resolveGenericError(), echoIdentifier);
			return VIEW_NAME;
		}

		Organization org = orgOpt.get();
		if (pendingClient != null
				&& !this.organizationLookup.isApplicationAllowed(realm.id(), org.id(), pendingClient)) {
			populateModel(model, realm, pendingClient, csrfToken, resolveGenericError(), echoIdentifier);
			return VIEW_NAME;
		}

		Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
		Optional<UUID> authenticatedUserId =
				this.principalResolver.resolveAuthenticatedUserId(authentication, realm.id());

		if (authenticatedUserId.isPresent()) {
			if (!this.organizationLookup.isEffectiveMember(realm.id(), org.id(), authenticatedUserId.get())) {
				populateModel(model, realm, pendingClient, csrfToken, resolveGenericError(), echoIdentifier);
				return VIEW_NAME;
			}
			this.organizationAuthContextService.setPendingContext(
					request,
					realm.id(),
					pendingClient != null ? pendingClient.clientId() : null,
					org
			);
			String savedTarget = extractSafeSavedRequestTarget(request);
			if (savedTarget != null) {
				return "redirect:" + savedTarget;
			}
		}
		else {
			this.organizationAuthContextService.setPendingContext(
					request,
					realm.id(),
					pendingClient != null ? pendingClient.clientId() : null,
					org
			);
		}

		return "redirect:/realms/" + realm.name() + "/login";
	}

	@PostMapping("/realms/{realm}/login/organization/clear")
	public String clearDiscovery(HttpServletRequest request) {
		Realm realm = RealmContext.current();
		this.organizationAuthContextService.clearPendingContext(request);
		return "redirect:/realms/" + realm.name() + "/login";
	}

	private @Nullable OAuth2Client resolvePendingClient(Realm realm, HttpServletRequest request) {
		String pendingClientId = ClientKeyResolver.resolvePendingOAuth2ClientId(request, realm.name());
		if (pendingClientId == null) {
			return null;
		}
		return this.clientService.findByClientId(realm.id(), pendingClientId)
				.filter(OAuth2Client::enabled)
				.orElse(null);
	}

	private static @Nullable String extractSafeSavedRequestTarget(HttpServletRequest request) {
		HttpSession session = request.getSession(false);
		if (session == null) {
			return null;
		}
		Object attr = session.getAttribute(SAVED_REQUEST_ATTRIBUTE);
		if (!(attr instanceof SavedRequest savedRequest)) {
			return null;
		}
		return SafeRedirectValidator.extractSafeRelativePathFromSavedRequest(
				savedRequest.getRedirectUrl(),
				request.getContextPath()
		);
	}

	private String resolveGenericError() {
		if (this.messageSource == null) {
			return DEFAULT_ERROR_MESSAGE;
		}
		return this.messageSource.getMessage(
				ERROR_KEY,
				null,
				DEFAULT_ERROR_MESSAGE,
				LocaleContextHolder.getLocale()
		);
	}

	private static void populateModel(
			Model model,
			Realm realm,
			@Nullable OAuth2Client pendingClient,
			@Nullable CsrfToken csrfToken,
			@Nullable String errorMessage,
			String identifier
	) {
		boolean allowPersonalLogin = pendingClient == null
				|| pendingClient.loginExperience() != ClientLoginExperience.BUSINESS_USERS;
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfParameterName", csrfToken != null ? csrfToken.getParameterName() : "_csrf");
		model.addAttribute("csrfToken", csrfToken != null ? csrfToken.getToken() : "");
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("identifier", identifier);
		model.addAttribute("clientName", pendingClient != null ? pendingClient.clientName() : null);
		model.addAttribute("allowPersonalLogin", allowPersonalLogin);
	}

}
