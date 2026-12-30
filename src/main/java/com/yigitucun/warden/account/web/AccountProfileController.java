package com.yigitucun.warden.account.web;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import com.yigitucun.warden.accesscontrol.application.AccessRuleService;
import com.yigitucun.warden.accesscontrol.application.EmailIdentifierNormalizer;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.email.domain.RealmEmailTemplate;
import com.yigitucun.warden.idp.application.FederatedIdentityNotFoundException;
import com.yigitucun.warden.idp.application.FederatedIdentityService;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.application.LastAuthMethodException;
import com.yigitucun.warden.idp.domain.FederatedIdentity;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.oauth2.infrastructure.WardenOAuth2AuthorizationConsentService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.session.domain.UserSession;
import com.yigitucun.warden.token.application.ActionTokenService;
import com.yigitucun.warden.token.application.IssuedActionToken;
import com.yigitucun.warden.token.domain.ActionTokenType;
import com.yigitucun.warden.user.application.UserAlreadyExistsException;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenLocalizer;
import com.yigitucun.warden.web.WardenPublicUrl;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.LocaleResolver;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import org.springframework.web.util.UriComponentsBuilder;

import static com.yigitucun.warden.account.web.AccountWebSupport.HX_REQUEST_HEADER;
import static com.yigitucun.warden.account.web.AccountWebSupport.emptyIfNull;
import static com.yigitucun.warden.account.web.AccountWebSupport.isHtmxRequest;

@Controller
@RequestMapping("/realms/{realm}/account")
public class AccountProfileController {

	private final AccountWebSupport support;
	private final UserService userService;
	private final UserSessionService userSessionService;
	private final ActionTokenService actionTokenService;
	private final EmailMfaService emailMfaService;
	private final TrustedDeviceService trustedDeviceService;
	private final FederatedIdentityService federatedIdentityService;
	private final IdentityProviderService identityProviderService;
	private final RealmSmtpService realmSmtpService;
	private final EmailTemplateService managedEmailTemplateService;
	private final WardenOAuth2AuthorizationConsentService authorizationConsentService;
	private final AuditLogService auditLogService;
	private final LocaleResolver localeResolver;
	private final WardenLocalizer localizer;
	private final WardenPublicUrl publicUrl;
	private final @Nullable AccessRuleService accessRuleService;

	public AccountProfileController(
			AccountWebSupport support,
			UserService userService,
			UserSessionService userSessionService,
			ActionTokenService actionTokenService,
			EmailMfaService emailMfaService,
			TrustedDeviceService trustedDeviceService,
			FederatedIdentityService federatedIdentityService,
			IdentityProviderService identityProviderService,
			RealmSmtpService realmSmtpService,
			EmailTemplateService managedEmailTemplateService,
			WardenOAuth2AuthorizationConsentService authorizationConsentService,
			AuditLogService auditLogService,
			LocaleResolver localeResolver,
			WardenLocalizer localizer,
			WardenPublicUrl publicUrl,
			@Nullable AccessRuleService accessRuleService
	) {
		this.support = support;
		this.userService = userService;
		this.userSessionService = userSessionService;
		this.actionTokenService = actionTokenService;
		this.emailMfaService = emailMfaService;
		this.trustedDeviceService = trustedDeviceService;
		this.federatedIdentityService = federatedIdentityService;
		this.identityProviderService = identityProviderService;
		this.realmSmtpService = realmSmtpService;
		this.managedEmailTemplateService = managedEmailTemplateService;
		this.authorizationConsentService = authorizationConsentService;
		this.auditLogService = auditLogService;
		this.localeResolver = localeResolver;
		this.localizer = localizer;
		this.publicUrl = publicUrl;
		this.accessRuleService = accessRuleService;
	}

	@GetMapping
	public String profile(
			@RequestParam(name = "tab", defaultValue = "general") String tab,
			@RequestParam(name = "q", defaultValue = "") String sessionQuery,
			@RequestParam(name = "linkStatus", required = false) String linkStatus,
			@RequestParam(name = "linkProvider", required = false) String linkProvider,
			@RequestParam(name = "linkError", required = false) String linkError,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			Model model
	) {
		Realm realm = RealmContext.current();
		User user = this.support.requireUserInRealm(authentication, realm);
		String activeSection = "sessions".equalsIgnoreCase(tab)
				? "sessions"
				: ("apps".equalsIgnoreCase(tab) ? "apps" : "general");
		String trimmedQuery = sessionQuery.trim();
		HttpSession httpSession = request.getSession(false);

		this.support.populateCommon(model, realm, user, "profile", csrfToken);
		populateProfileSummaryAttributes(model, realm, user, activeSection, trimmedQuery, httpSession);
		model.addAttribute("email", emptyIfNull(user.email()));
		model.addAttribute("firstName", emptyIfNull(user.firstName()));
		model.addAttribute("lastName", emptyIfNull(user.lastName()));
		if (!model.containsAttribute("profileErrorMessage")) {
			model.addAttribute("profileErrorMessage", null);
		}
		if (!model.containsAttribute("profileStatusMessage")) {
			model.addAttribute("profileStatusMessage", null);
		}
		if (!model.containsAttribute("sessionsStatusMessage")) {
			model.addAttribute("sessionsStatusMessage", null);
		}
		if (!model.containsAttribute("connectedAppsStatusMessage")) {
			model.addAttribute("connectedAppsStatusMessage", null);
		}
		if ("linked".equalsIgnoreCase(linkStatus)) {
			String displayProvider = resolveProviderDisplayName(realm.id(), linkProvider);
			model.addAttribute("linkedIdentitiesStatusMessage",
					this.localizer.text("account.linkedIdentities.status.linked", displayProvider));
		}
		else if (!model.containsAttribute("linkedIdentitiesStatusMessage")) {
			model.addAttribute("linkedIdentitiesStatusMessage", null);
		}
		String mappedLinkError = resolveLinkErrorMessage(linkError);
		if (mappedLinkError != null) {
			model.addAttribute("linkedIdentitiesErrorMessage", mappedLinkError);
		}
		else if (!model.containsAttribute("linkedIdentitiesErrorMessage")) {
			model.addAttribute("linkedIdentitiesErrorMessage", null);
		}
		return "pages/account/profile";
	}

	@PostMapping("/preferences/language")
	public String updateLanguage(
			@RequestParam(name = "language", defaultValue = "en") String language,
			HttpServletRequest request,
			HttpServletResponse response
	) {
		Realm realm = RealmContext.current();
		Locale targetLocale = "tr".equalsIgnoreCase(language.trim())
				? Locale.forLanguageTag("tr")
				: Locale.ENGLISH;
		this.localeResolver.setLocale(request, response, targetLocale);
		return "redirect:/realms/" + realm.name() + "/account?tab=general";
	}

	@PostMapping("/profile")
	public String updateProfile(
			@RequestParam(name = "email", defaultValue = "") String email,
			@RequestParam(name = "firstName", defaultValue = "") String firstName,
			@RequestParam(name = "lastName", defaultValue = "") String lastName,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = RealmContext.current();
		User existing = this.support.requireUserInRealm(authentication, realm);

		String trimmedEmail = email.trim();
		String normalizedEmail = trimmedEmail.isEmpty() ? null : EmailIdentifierNormalizer.normalizeEmailLenient(trimmedEmail);
		String trimmedFirstName = firstName.trim();
		String trimmedLastName = lastName.trim();
		boolean emailChanged = !Objects.equals(existing.email(), normalizedEmail);

		if (emailChanged && normalizedEmail != null && this.accessRuleService != null
				&& this.accessRuleService.isBlocked(realm.id(), normalizedEmail)) {
			response.setStatus(HttpStatus.FORBIDDEN.value());
			String errorMessage = this.localizer.text("register.error.blockedIdentifier");
			return renderProfileError(realm, existing, trimmedEmail, trimmedFirstName, trimmedLastName,
					errorMessage, hxRequest, csrfToken, model);
		}

		try {
			User updated = this.userService.updateProfile(
					realm.id(), existing.id(), normalizedEmail != null ? normalizedEmail : trimmedEmail, trimmedFirstName, trimmedLastName);

			boolean sendVerification = emailChanged && realm.emailVerificationRequired() && updated.email() != null;
			if (sendVerification) {
				RealmEmailTemplate template = this.managedEmailTemplateService.getOrDefault(
						realm.id(), EmailTemplateKey.VERIFICATION_EMAIL);
				IssuedActionToken issued = this.actionTokenService.issueToken(
						realm.id(),
						updated.id(),
						ActionTokenType.EMAIL_VERIFICATION,
						Duration.ofSeconds(template.effectiveUrlLifetimeSeconds())
				);
				String baseUrl = this.publicUrl.baseUrl();
				sendVerificationEmailIfEnabled(realm, updated, issued.rawToken(), baseUrl);
			}

			this.auditLogService.record(
					realm.id(),
					updated.id(),
					updated.username(),
					AuditAction.USER_PROFILE_UPDATED,
					"USER",
					updated.id().toString(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					emailChanged ? "email-updated" : null
			);

			String statusMessage = this.localizer.text(
					sendVerification ? "account.profile.status.updatedVerify" : "account.profile.status.updated"
			);
			if (isHtmxRequest(hxRequest)) {
				this.support.populateCommon(model, realm, updated, "profile", csrfToken);
				model.addAttribute("email", emptyIfNull(updated.email()));
				model.addAttribute("firstName", emptyIfNull(updated.firstName()));
				model.addAttribute("lastName", emptyIfNull(updated.lastName()));
				model.addAttribute("profileErrorMessage", null);
				model.addAttribute("profileStatusMessage", statusMessage);
				return "pages/account/profileForm";
			}
			redirectAttributes.addFlashAttribute("profileStatusMessage", statusMessage);
			return "redirect:/realms/" + realm.name() + "/account";
		}
		catch (UserAlreadyExistsException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.localizer.text("account.profile.error.emailAlreadyExists");
			return renderProfileError(realm, existing, trimmedEmail, trimmedFirstName, trimmedLastName,
					errorMessage, hxRequest, csrfToken, model);
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.localizer.text("account.profile.error.emailInvalid");
			return renderProfileError(realm, existing, trimmedEmail, trimmedFirstName, trimmedLastName,
					errorMessage, hxRequest, csrfToken, model);
		}
	}

	@PostMapping("/identities/{identityId}/unlink")
	public String unlinkIdentity(
			@PathVariable("identityId") UUID identityId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = this.support.requirePrincipalInRealm(authentication, realm);
		if (!realm.allowSelfServiceAccountLinking()) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Self-service account linking is disabled for this realm");
		}
		User user = this.userService.getById(realm.id(), principal.getUserId());

		try {
			FederatedIdentity unlinked = this.federatedIdentityService.unlinkIdentitySelfService(
					realm.id(), user.id(), identityId);
			IdentityProvider provider = this.identityProviderService.findById(realm.id(), unlinked.providerId())
					.orElse(null);
			String providerAlias = provider != null ? provider.alias() : unlinked.providerId().toString();
			String providerDisplayName = provider != null ? provider.displayName() : providerAlias;
			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.FEDERATED_IDENTITY_UNLINKED,
					"USER",
					user.id().toString(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					"provider=" + providerAlias
							+ ", providerId=" + unlinked.providerId()
							+ ", targetUserId=" + user.id()
			);
			String statusMessage = this.localizer.text("account.linkedIdentities.status.unlinked", providerDisplayName);
			if (isHtmxRequest(hxRequest)) {
				this.support.populateCommon(model, realm, user, "profile", csrfToken);
				populateLinkedIdentitiesAttributes(model, realm, user);
				model.addAttribute("linkedIdentitiesStatusMessage", statusMessage);
				model.addAttribute("linkedIdentitiesErrorMessage", null);
				return "pages/account/linkedIdentitiesSection";
			}
			redirectAttributes.addFlashAttribute("linkedIdentitiesStatusMessage", statusMessage);
			return "redirect:/realms/" + realm.name() + "/account?tab=general";
		}
		catch (FederatedIdentityNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Linked identity not found: " + identityId, ex);
		}
		catch (LastAuthMethodException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.localizer.text("account.linkedIdentities.error.lastAuthMethod");
			this.support.populateCommon(model, realm, user, "profile", csrfToken);
			populateLinkedIdentitiesAttributes(model, realm, user);
			model.addAttribute("linkedIdentitiesErrorMessage", errorMessage);
			model.addAttribute("linkedIdentitiesStatusMessage", null);
			if (isHtmxRequest(hxRequest)) {
				return "pages/account/linkedIdentitiesSection";
			}
			populateProfileSummaryAttributes(model, realm, user, "general", "", request.getSession(false));
			model.addAttribute("email", emptyIfNull(user.email()));
			model.addAttribute("firstName", emptyIfNull(user.firstName()));
			model.addAttribute("lastName", emptyIfNull(user.lastName()));
			model.addAttribute("profileErrorMessage", null);
			model.addAttribute("profileStatusMessage", null);
			model.addAttribute("sessionsStatusMessage", null);
			model.addAttribute("connectedAppsStatusMessage", null);
			return "pages/account/profile";
		}
	}

	@PostMapping("/consents/{registeredClientId}/revoke")
	public String revokeConsent(
			@PathVariable("registeredClientId") UUID registeredClientId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = RealmContext.current();
		User user = this.support.requireUserInRealm(authentication, realm);

		boolean revoked = this.authorizationConsentService.revokeConsent(
				realm.id(),
				registeredClientId,
				user.username()
		);
		if (!revoked) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Consent not found");
		}

		this.auditLogService.record(
				realm.id(),
				user.id(),
				user.username(),
				AuditAction.OAUTH2_CONSENT_REVOKED,
				"OAUTH2_CONSENT",
				registeredClientId.toString(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				user.username()
		);

		String statusMessage = this.localizer.text("account.connectedApps.status.revoked");
		if (isHtmxRequest(hxRequest)) {
			this.support.populateCommon(model, realm, user, "profile", csrfToken);
			model.addAttribute("connectedApps",
					this.authorizationConsentService.findConsentsByRealmAndPrincipal(realm.id(), user.username()));
			model.addAttribute("connectedAppsStatusMessage", statusMessage);
			return "pages/account/connectedAppsSection";
		}
		redirectAttributes.addFlashAttribute("connectedAppsStatusMessage", statusMessage);
		return "redirect:/realms/" + realm.name() + "/account?tab=apps";
	}

	private String renderProfileError(
			Realm realm,
			User user,
			String email,
			String firstName,
			String lastName,
			String errorMessage,
			String hxRequest,
			CsrfToken csrfToken,
			Model model
	) {
		this.support.populateCommon(model, realm, user, "profile", csrfToken);
		populateProfileSummaryAttributes(model, realm, user, "general", "", null);
		model.addAttribute("email", email);
		model.addAttribute("firstName", firstName);
		model.addAttribute("lastName", lastName);
		model.addAttribute("profileErrorMessage", errorMessage);
		model.addAttribute("profileStatusMessage", null);
		model.addAttribute("sessionsStatusMessage", null);
		return isHtmxRequest(hxRequest) ? "pages/account/profileForm" : "pages/account/profile";
	}

	private void populateProfileSummaryAttributes(
			Model model,
			Realm realm,
			User user,
			String profileTab,
			String sessionQuery,
			HttpSession httpSession
	) {
		boolean mfaEnabled = this.emailMfaService.hasAnyEnrolledMfaFactor(realm, user);
		List<UserSession> allActive = this.userSessionService.findActiveByUser(realm.id(), user.id());
		List<UserSession> filteredSessions = filterSessions(allActive, sessionQuery);
		String currentLang = LocaleContextHolder.getLocale().getLanguage();

		model.addAttribute("profileTab", profileTab);
		model.addAttribute("mfaEnabled", mfaEnabled);
		model.addAttribute("providerLabel", resolveProviderLabel(realm, user));
		model.addAttribute("currentLanguage", "tr".equalsIgnoreCase(currentLang) ? "tr" : "en");
		model.addAttribute("activeSessions", filteredSessions);
		model.addAttribute("trustedDevices", this.trustedDeviceService.listActiveDevices(realm.id(), user.id()));
		model.addAttribute("sessionQuery", sessionQuery != null ? sessionQuery : "");
		model.addAttribute("currentSessionId", httpSession != null ? httpSession.getId() : "");
		if (!model.containsAttribute("trustedDevicesStatusMessage")) {
			model.addAttribute("trustedDevicesStatusMessage", null);
		}
		model.addAttribute("connectedApps",
				this.authorizationConsentService.findConsentsByRealmAndPrincipal(realm.id(), user.username()));
		populateLinkedIdentitiesAttributes(model, realm, user);
	}

	private void populateLinkedIdentitiesAttributes(Model model, Realm realm, User user) {
		List<FederatedIdentity> links = this.federatedIdentityService.findAllByUser(realm.id(), user.id());
		List<IdentityProvider> allProviders = this.identityProviderService.findAllByRealm(realm.id());
		Map<UUID, IdentityProvider> providersById = allProviders.stream()
				.collect(Collectors.toMap(IdentityProvider::id, p -> p));
		Set<UUID> linkedProviderIds = links.stream()
				.map(FederatedIdentity::providerId)
				.collect(Collectors.toSet());

		List<AccountLinkedIdentityView> linkedViews = new ArrayList<>(links.size());
		for (FederatedIdentity link : links) {
			IdentityProvider provider = providersById.get(link.providerId());
			boolean canUnlink = this.federatedIdentityService.hasOtherAuthMethodExcluding(
					realm.id(), user.id(), link.id());
			linkedViews.add(new AccountLinkedIdentityView(
					link.id(),
					link.providerId(),
					provider != null ? provider.displayName() : link.providerId().toString(),
					provider != null ? provider.alias() : "unknown",
					provider != null ? provider.iconName() : "link-2",
					provider != null && provider.enabled(),
					link.externalEmail(),
					link.externalUsername(),
					link.createdAt(),
					link.lastUsedAt(),
					canUnlink
			));
		}

		List<IdentityProvider> availableProviders = allProviders.stream()
				.filter(IdentityProvider::enabled)
				.filter(p -> !linkedProviderIds.contains(p.id()))
				.toList();

		boolean showSection = !linkedViews.isEmpty() || !availableProviders.isEmpty();
		model.addAttribute("showLinkedIdentitiesSection", showSection);
		model.addAttribute("linkedIdentities", linkedViews);
		model.addAttribute("availableIdentityProviders", availableProviders);
	}

	private String resolveProviderDisplayName(UUID realmId, String alias) {
		if (alias == null || alias.isBlank()) {
			return this.localizer.text("account.linkedIdentities.providerFallback");
		}
		return this.identityProviderService.findByAlias(realmId, alias.trim())
				.map(IdentityProvider::displayName)
				.orElse(alias.trim());
	}

	private String resolveLinkErrorMessage(String errorCode) {
		if (errorCode == null || errorCode.isBlank()) {
			return null;
		}
		return switch (errorCode.trim().toLowerCase(Locale.ROOT)) {
			case "conflict_other_user" -> this.localizer.text("account.linkedIdentities.error.conflictOtherUser");
			case "already_linked" -> this.localizer.text("account.linkedIdentities.error.alreadyLinked");
			case "invalid_state" -> this.localizer.text("account.linkedIdentities.error.invalidState");
			case "disabled" -> this.localizer.text("account.linkedIdentities.error.selfServiceDisabled");
			case "provider_unavailable" -> this.localizer.text("account.linkedIdentities.error.providerUnavailable");
			default -> this.localizer.text("account.linkedIdentities.error.failed");
		};
	}

	private String resolveProviderLabel(Realm realm, User user) {
		List<FederatedIdentity> links = this.federatedIdentityService.findAllByUser(realm.id(), user.id());
		if (links.isEmpty()) {
			return this.localizer.text("account.profile.summary.providerDatabase");
		}
		Map<UUID, String> providerNames = this.identityProviderService.findAllByRealm(realm.id()).stream()
				.collect(Collectors.toMap(IdentityProvider::id, IdentityProvider::displayName));
		return links.stream()
				.map(link -> providerNames.getOrDefault(link.providerId(), link.providerId().toString()))
				.distinct()
				.collect(Collectors.joining(", "));
	}

	private static List<UserSession> filterSessions(List<UserSession> sessions, String query) {
		if (query == null || query.isBlank()) {
			return sessions;
		}
		String needle = query.trim().toLowerCase(Locale.ROOT);
		return sessions.stream()
				.filter(s -> (s.userAgent() != null && s.userAgent().toLowerCase(Locale.ROOT).contains(needle))
						|| (s.ipAddress() != null && s.ipAddress().toLowerCase(Locale.ROOT).contains(needle)))
				.toList();
	}

	private void sendVerificationEmailIfEnabled(Realm realm, User user, String rawToken, String baseUrl) {
		if (!this.realmSmtpService.getOrDefaults(realm.id()).enabled()) {
			return;
		}
		String verifyUrl = UriComponentsBuilder.fromUriString(baseUrl)
				.path("/realms/{realm}/verify-email")
				.queryParam("token", rawToken)
				.buildAndExpand(realm.name())
				.toUriString();
		this.managedEmailTemplateService.sendTransactionalEmail(
				realm,
				EmailTemplateKey.VERIFICATION_EMAIL,
				user,
				null,
				Map.of("url", verifyUrl)
		);
	}

}
