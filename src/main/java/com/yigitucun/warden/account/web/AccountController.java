package com.yigitucun.warden.account.web;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import com.yigitucun.warden.accesscontrol.application.AccessRuleService;
import com.yigitucun.warden.accesscontrol.application.EmailIdentifierNormalizer;
import com.yigitucun.warden.attackprotection.application.BreachedPasswordService;
import com.yigitucun.warden.attackprotection.application.BreachedPasswordService.BreachedPasswordEvaluation;
import com.yigitucun.warden.attackprotection.domain.HibpFlow;
import com.yigitucun.warden.attackprotection.web.ClientKeyResolver;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.credential.application.PasswordPolicyViolationException;
import com.yigitucun.warden.credential.application.PasswordReuseException;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailRecipient;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.application.RenderedEmail;
import com.yigitucun.warden.email.application.TransactionalEmailTemplateService;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.email.domain.RealmEmailTemplate;
import com.yigitucun.warden.idp.application.FederatedIdentityNotFoundException;
import com.yigitucun.warden.idp.application.FederatedIdentityService;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.application.LastAuthMethodException;
import com.yigitucun.warden.idp.domain.FederatedIdentity;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.InvalidMfaCodeException;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TotpSetupData;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.mfa.domain.MfaFactorType;
import com.yigitucun.warden.oauth2.infrastructure.WardenOAuth2AuthorizationConsentService;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.security.application.SafeRedirectValidator;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.session.application.UserSessionNotFoundException;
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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.LocaleResolver;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import org.springframework.web.util.UriComponentsBuilder;

@Controller
@RequestMapping("/realms/{realm}/account")
public class AccountController {

	private static final String HX_REQUEST_HEADER = "HX-Request";
	private static final String ADMIN_ACTIVE_REALM_SESSION_ATTRIBUTE = "WARDEN_ADMIN_ACTIVE_REALM";

	private final RealmService realmService;
	private final UserService userService;
	private final CredentialService credentialService;
	private final UserSessionService userSessionService;
	private final ActionTokenService actionTokenService;
	private final TotpMfaService totpMfaService;
	private final EmailMfaService emailMfaService;
	private final TrustedDeviceService trustedDeviceService;
	private final PasskeyService passkeyService;
	private final FederatedIdentityService federatedIdentityService;
	private final IdentityProviderService identityProviderService;
	private final RealmSmtpService realmSmtpService;
	private final EmailSender emailSender;
	private final TransactionalEmailTemplateService emailTemplateService;
	private final EmailTemplateService managedEmailTemplateService;
	private final OAuth2ClientService oauth2ClientService;
	private final WardenOAuth2AuthorizationConsentService authorizationConsentService;
	private final AuditLogService auditLogService;
	private final BreachedPasswordService breachedPasswordService;
	private final LocaleResolver localeResolver;
	private final WardenLocalizer localizer;
	private final WardenPublicUrl publicUrl;
	private final @org.jspecify.annotations.Nullable AccessRuleService accessRuleService;

	public AccountController(
			RealmService realmService,
			UserService userService,
			CredentialService credentialService,
			UserSessionService userSessionService,
			ActionTokenService actionTokenService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			TrustedDeviceService trustedDeviceService,
			PasskeyService passkeyService,
			FederatedIdentityService federatedIdentityService,
			IdentityProviderService identityProviderService,
			RealmSmtpService realmSmtpService,
			EmailSender emailSender,
			TransactionalEmailTemplateService emailTemplateService,
			EmailTemplateService managedEmailTemplateService,
			OAuth2ClientService oauth2ClientService,
			WardenOAuth2AuthorizationConsentService authorizationConsentService,
			AuditLogService auditLogService,
			BreachedPasswordService breachedPasswordService,
			LocaleResolver localeResolver,
			WardenLocalizer localizer,
			WardenPublicUrl publicUrl,
			@org.jspecify.annotations.Nullable AccessRuleService accessRuleService
	) {
		this.realmService = realmService;
		this.userService = userService;
		this.credentialService = credentialService;
		this.userSessionService = userSessionService;
		this.actionTokenService = actionTokenService;
		this.totpMfaService = totpMfaService;
		this.emailMfaService = emailMfaService;
		this.trustedDeviceService = trustedDeviceService;
		this.passkeyService = passkeyService;
		this.federatedIdentityService = federatedIdentityService;
		this.identityProviderService = identityProviderService;
		this.realmSmtpService = realmSmtpService;
		this.emailSender = emailSender;
		this.emailTemplateService = emailTemplateService;
		this.managedEmailTemplateService = managedEmailTemplateService;
		this.oauth2ClientService = oauth2ClientService;
		this.authorizationConsentService = authorizationConsentService;
		this.auditLogService = auditLogService;
		this.breachedPasswordService = breachedPasswordService;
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
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		User user = this.userService.getById(realm.id(), principal.getUserId());
		String activeSection = "sessions".equalsIgnoreCase(tab)
				? "sessions"
				: ("apps".equalsIgnoreCase(tab) ? "apps" : "general");
		String trimmedQuery = sessionQuery.trim();
		HttpSession httpSession = request.getSession(false);

		populateCommon(model, realm, user, "profile", csrfToken);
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
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		User existing = this.userService.getById(realm.id(), principal.getUserId());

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
				populateCommon(model, realm, updated, "profile", csrfToken);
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

	@GetMapping("/security")
	public String security(Authentication authentication, CsrfToken csrfToken, Model model) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		User user = this.userService.getById(realm.id(), principal.getUserId());

		populateCommon(model, realm, user, "security", csrfToken);
		populateMfaAttributes(model, realm, user);
		if (!model.containsAttribute("passwordErrorMessage")) {
			model.addAttribute("passwordErrorMessage", null);
		}
		if (!model.containsAttribute("passwordStatusMessage")) {
			model.addAttribute("passwordStatusMessage", null);
		}
		if (!model.containsAttribute("passwordWarningMessage")) {
			model.addAttribute("passwordWarningMessage", null);
		}
		return "pages/account/security";
	}

	@PostMapping("/mfa/setup")
	public String beginMfaSetup(
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		User user = this.userService.getById(realm.id(), principal.getUserId());

		if (!this.totpMfaService.isMfaEnabled(realm.id(), user.id())) {
			TotpSetupData setupData = this.totpMfaService.beginEnrollment(realm, user);
			model.addAttribute("mfaSetupData", setupData);
		}
		if (isHtmxRequest(hxRequest)) {
			populateCommon(model, realm, user, "security", csrfToken);
			populateMfaAttributes(model, realm, user);
			return "pages/account/mfaSection";
		}
		return "redirect:/realms/" + realm.name() + "/account/security";
	}

	@PostMapping("/mfa/cancel")
	public String cancelMfaSetup(
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		User user = this.userService.getById(realm.id(), principal.getUserId());

		this.totpMfaService.cancelPendingEnrollment(realm.id(), user.id());
		if (isHtmxRequest(hxRequest)) {
			populateCommon(model, realm, user, "security", csrfToken);
			populateMfaAttributes(model, realm, user);
			return "pages/account/mfaSection";
		}
		return "redirect:/realms/" + realm.name() + "/account/security";
	}

	@PostMapping("/mfa/confirm")
	public String confirmMfaSetup(
			@RequestParam(name = "code", defaultValue = "") String code,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		User user = this.userService.getById(realm.id(), principal.getUserId());

		try {
			List<String> recoveryCodes = this.totpMfaService.confirmEnrollment(realm.id(), user.id(), code);
			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.MFA_ENABLED,
					"USER",
					user.id().toString(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					null
			);
			String statusMessage = this.localizer.text("account.mfa.status.enabled");
			if (isHtmxRequest(hxRequest)) {
				populateCommon(model, realm, user, "security", csrfToken);
				model.addAttribute("mfaEnabled", true);
				model.addAttribute("mfaSetupRequired", false);
				model.addAttribute("canDisableTotp",
						!isMfaRequiredForCurrentUser(realm)
								|| this.emailMfaService.hasOtherEnrolledMfaFactorExcluding(realm, user, MfaFactorType.TOTP));
				model.addAttribute("mfaSetupData", null);
				model.addAttribute("unusedRecoveryCodes", (long) recoveryCodes.size());
				model.addAttribute("oneTimeRecoveryCodes", recoveryCodes);
				model.addAttribute("mfaErrorMessage", null);
				model.addAttribute("mfaStatusMessage", statusMessage);
				return "pages/account/mfaSection";
			}
			redirectAttributes.addFlashAttribute("oneTimeRecoveryCodes", recoveryCodes);
			redirectAttributes.addFlashAttribute("mfaStatusMessage", statusMessage);
			return "redirect:/realms/" + realm.name() + "/account/security";
		}
		catch (InvalidMfaCodeException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.localizer.text("account.mfa.error.invalidCode");
			populateCommon(model, realm, user, "security", csrfToken);
			populateMfaAttributes(model, realm, user);
			model.addAttribute("mfaErrorMessage", errorMessage);
			model.addAttribute("mfaStatusMessage", null);
			if (isHtmxRequest(hxRequest)) {
				return "pages/account/mfaSection";
			}
			model.addAttribute("passwordErrorMessage", null);
			model.addAttribute("passwordStatusMessage", null);
			return "pages/account/security";
		}
	}

	@PostMapping("/mfa/disable")
	public String disableMfa(
			@RequestParam(name = "currentPassword", defaultValue = "") String currentPassword,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		User user = this.userService.getById(realm.id(), principal.getUserId());

		String passwordError = null;
		if (currentPassword.isEmpty()) {
			passwordError = this.localizer.text("account.security.error.currentPasswordRequired");
		}
		else if (!this.credentialService.verifyPassword(realm.id(), user.id(), currentPassword)) {
			passwordError = this.localizer.text("account.security.error.currentPasswordInvalid");
		}

		if (passwordError != null) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateCommon(model, realm, user, "security", csrfToken);
			populateMfaAttributes(model, realm, user);
			model.addAttribute("mfaErrorMessage", passwordError);
			model.addAttribute("mfaStatusMessage", null);
			if (isHtmxRequest(hxRequest)) {
				return "pages/account/mfaSection";
			}
			model.addAttribute("passwordErrorMessage", null);
			model.addAttribute("passwordStatusMessage", null);
			return "pages/account/security";
		}

		if (isMfaRequiredForCurrentUser(realm)
				&& !this.emailMfaService.hasOtherEnrolledMfaFactorExcluding(realm, user, MfaFactorType.TOTP)) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateCommon(model, realm, user, "security", csrfToken);
			populateMfaAttributes(model, realm, user);
			model.addAttribute("mfaErrorMessage", this.localizer.text("account.mfa.error.lastFactorRequired"));
			model.addAttribute("mfaStatusMessage", null);
			if (isHtmxRequest(hxRequest)) {
				return "pages/account/mfaSection";
			}
			model.addAttribute("passwordErrorMessage", null);
			model.addAttribute("passwordStatusMessage", null);
			return "pages/account/security";
		}

		this.totpMfaService.disableMfa(realm.id(), user.id());
		this.auditLogService.record(
				realm.id(),
				user.id(),
				user.username(),
				AuditAction.MFA_DISABLED,
				"USER",
				user.id().toString(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				null
		);

		String statusMessage = this.localizer.text("account.mfa.status.disabled");
		if (isHtmxRequest(hxRequest)) {
			populateCommon(model, realm, user, "security", csrfToken);
			populateMfaAttributes(model, realm, user);
			model.addAttribute("mfaStatusMessage", statusMessage);
			return "pages/account/mfaSection";
		}
		redirectAttributes.addFlashAttribute("mfaStatusMessage", statusMessage);
		return "redirect:/realms/" + realm.name() + "/account/security";
	}

	@PostMapping("/mfa/email/enable")
	public String enableEmailMfa(
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		User user = this.userService.getById(realm.id(), principal.getUserId());

		try {
			User updated = this.emailMfaService.enableForUser(
					realm, user, request.getRemoteAddr(), request.getHeader("User-Agent"));
			String statusMessage = this.localizer.text("account.emailMfa.status.enabled");
			if (isHtmxRequest(hxRequest)) {
				populateCommon(model, realm, updated, "security", csrfToken);
				populateMfaAttributes(model, realm, updated);
				model.addAttribute("emailMfaStatusMessage", statusMessage);
				return "pages/account/emailMfaSection";
			}
			redirectAttributes.addFlashAttribute("emailMfaStatusMessage", statusMessage);
			return "redirect:/realms/" + realm.name() + "/account/security";
		}
		catch (IllegalStateException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = !realm.emailMfaEnabled()
					? this.localizer.text("account.emailMfa.error.realmDisabled")
					: this.localizer.text("account.emailMfa.error.verifiedEmailRequired");
			populateCommon(model, realm, user, "security", csrfToken);
			populateMfaAttributes(model, realm, user);
			model.addAttribute("emailMfaErrorMessage", errorMessage);
			model.addAttribute("emailMfaStatusMessage", null);
			if (isHtmxRequest(hxRequest)) {
				return "pages/account/emailMfaSection";
			}
			model.addAttribute("passwordErrorMessage", null);
			model.addAttribute("passwordStatusMessage", null);
			return "pages/account/security";
		}
	}

	@PostMapping("/mfa/email/disable")
	public String disableEmailMfa(
			@RequestParam(name = "currentPassword", defaultValue = "") String currentPassword,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		User user = this.userService.getById(realm.id(), principal.getUserId());

		String passwordError = null;
		if (currentPassword.isEmpty()) {
			passwordError = this.localizer.text("account.security.error.currentPasswordRequired");
		}
		else if (!this.credentialService.verifyPassword(realm.id(), user.id(), currentPassword)) {
			passwordError = this.localizer.text("account.security.error.currentPasswordInvalid");
		}

		if (passwordError != null) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateCommon(model, realm, user, "security", csrfToken);
			populateMfaAttributes(model, realm, user);
			model.addAttribute("emailMfaErrorMessage", passwordError);
			model.addAttribute("emailMfaStatusMessage", null);
			if (isHtmxRequest(hxRequest)) {
				return "pages/account/emailMfaSection";
			}
			model.addAttribute("passwordErrorMessage", null);
			model.addAttribute("passwordStatusMessage", null);
			return "pages/account/security";
		}

		try {
			User updated = this.emailMfaService.disableForUser(
					realm, user, request.getRemoteAddr(), request.getHeader("User-Agent"));
			String statusMessage = this.localizer.text("account.emailMfa.status.disabled");
			if (isHtmxRequest(hxRequest)) {
				populateCommon(model, realm, updated, "security", csrfToken);
				populateMfaAttributes(model, realm, updated);
				model.addAttribute("emailMfaStatusMessage", statusMessage);
				return "pages/account/emailMfaSection";
			}
			redirectAttributes.addFlashAttribute("emailMfaStatusMessage", statusMessage);
			return "redirect:/realms/" + realm.name() + "/account/security";
		}
		catch (IllegalStateException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateCommon(model, realm, user, "security", csrfToken);
			populateMfaAttributes(model, realm, user);
			model.addAttribute("emailMfaErrorMessage", this.localizer.text("account.mfa.error.lastFactorRequired"));
			model.addAttribute("emailMfaStatusMessage", null);
			if (isHtmxRequest(hxRequest)) {
				return "pages/account/emailMfaSection";
			}
			model.addAttribute("passwordErrorMessage", null);
			model.addAttribute("passwordStatusMessage", null);
			return "pages/account/security";
		}
	}

	@PostMapping("/password")
	public String changePassword(
			@RequestParam(name = "currentPassword", defaultValue = "") String currentPassword,
			@RequestParam(name = "newPassword", defaultValue = "") String newPassword,
			@RequestParam(name = "confirmPassword", defaultValue = "") String confirmPassword,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		User user = this.userService.getById(realm.id(), principal.getUserId());

		if (currentPassword.isEmpty()) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			return renderPasswordError(realm, user,
					this.localizer.text("account.security.error.currentPasswordRequired"), hxRequest, csrfToken, model);
		}
		if (!this.credentialService.verifyPassword(realm.id(), user.id(), currentPassword)) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			return renderPasswordError(realm, user,
					this.localizer.text("account.security.error.currentPasswordInvalid"), hxRequest, csrfToken, model);
		}
		String validationError = validateNewPassword(realm, newPassword, confirmPassword);
		if (validationError != null) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			return renderPasswordError(realm, user, validationError, hxRequest, csrfToken, model);
		}

		try {
			this.credentialService.validatePassword(realm.id(), newPassword);
			this.credentialService.assertPasswordNotReused(realm.id(), user.id(), newPassword);
			BreachedPasswordEvaluation hibpResult = this.breachedPasswordService.evaluate(
					realm.id(),
					newPassword,
					HibpFlow.PASSWORD_CHANGE,
					ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService),
					EmailRecipient.fromUser(user)
			);
			if (hibpResult == BreachedPasswordEvaluation.BLOCKED) {
				response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
				return renderPasswordError(realm, user,
						this.localizer.text("attackProtection.hibp.blocked"), hxRequest, csrfToken, model);
			}
			if (hibpResult == BreachedPasswordEvaluation.UNAVAILABLE_FAIL_CLOSED) {
				response.setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
				return renderPasswordError(realm, user,
						this.localizer.text("attackProtection.hibp.unavailable"), hxRequest, csrfToken, model);
			}

			this.credentialService.setPassword(realm.id(), user.id(), newPassword);
			HttpSession session = request.getSession(false);
			this.userSessionService.revokeOtherUserSessions(
					realm.id(), user.id(), session != null ? session.getId() : null);
			if (this.trustedDeviceService != null) {
				this.trustedDeviceService.revokeAllDevices(realm.id(), user.id());
				this.trustedDeviceService.clearCookie(realm, request, response);
			}

			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.USER_PASSWORD_CHANGED,
					"USER",
					user.id().toString(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					null
			);

			String statusMessage = this.localizer.text("account.security.status.passwordChanged");
			String warningMessage = hibpResult == BreachedPasswordEvaluation.WARN
					? this.localizer.text("attackProtection.hibp.warning")
					: null;
			if (isHtmxRequest(hxRequest)) {
				populateCommon(model, realm, user, "security", csrfToken);
				model.addAttribute("passwordErrorMessage", null);
				model.addAttribute("passwordStatusMessage", statusMessage);
				model.addAttribute("passwordWarningMessage", warningMessage);
				return "pages/account/passwordForm";
			}
			redirectAttributes.addFlashAttribute("passwordStatusMessage", statusMessage);
			if (warningMessage != null) {
				redirectAttributes.addFlashAttribute("passwordWarningMessage", warningMessage);
			}
			return "redirect:/realms/" + realm.name() + "/account/security";
		}
		catch (PasswordReuseException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			return renderPasswordError(realm, user,
					this.localizer.text("account.security.error.passwordReused", ex.getHistoryCount()), hxRequest, csrfToken, model);
		}
		catch (PasswordPolicyViolationException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			return renderPasswordError(realm, user, resolvePasswordPolicyError(ex), hxRequest, csrfToken, model);
		}
	}

	@GetMapping("/sessions")
	public String sessions(
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		User user = this.userService.getById(realm.id(), principal.getUserId());
		HttpSession httpSession = request.getSession(false);

		populateCommon(model, realm, user, "sessions", csrfToken);
		model.addAttribute("activeSessions", this.userSessionService.findActiveByUser(realm.id(), user.id()));
		model.addAttribute("currentSessionId", httpSession != null ? httpSession.getId() : "");
		model.addAttribute("trustedDevices", this.trustedDeviceService.listActiveDevices(realm.id(), user.id()));
		if (!model.containsAttribute("sessionsStatusMessage")) {
			model.addAttribute("sessionsStatusMessage", null);
		}
		if (!model.containsAttribute("trustedDevicesStatusMessage")) {
			model.addAttribute("trustedDevicesStatusMessage", null);
		}
		return "pages/account/sessions";
	}

	@PostMapping("/trusted-devices/{deviceId}/revoke")
	public String revokeTrustedDevice(
			@PathVariable("deviceId") UUID deviceId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		User user = this.userService.getById(realm.id(), principal.getUserId());

		boolean revoked = this.trustedDeviceService.revokeDevice(realm.id(), user.id(), deviceId);
		if (!revoked) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Trusted device not found: " + deviceId);
		}
		this.auditLogService.record(
				realm.id(),
				user.id(),
				user.username(),
				AuditAction.TRUSTED_DEVICE_REVOKED,
				"TRUSTED_DEVICE",
				deviceId.toString(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				user.username()
		);
		String statusMessage = this.localizer.text("account.trustedDevices.status.revokedOne");
		if (isHtmxRequest(hxRequest)) {
			populateCommon(model, realm, user, "sessions", csrfToken);
			model.addAttribute("trustedDevices", this.trustedDeviceService.listActiveDevices(realm.id(), user.id()));
			model.addAttribute("trustedDevicesStatusMessage", statusMessage);
			return "pages/account/trustedDevicesSection";
		}
		redirectAttributes.addFlashAttribute("trustedDevicesStatusMessage", statusMessage);
		return "redirect:/realms/" + realm.name() + "/account?tab=sessions";
	}

	@PostMapping("/trusted-devices/revoke-all")
	public String revokeAllTrustedDevices(
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		User user = this.userService.getById(realm.id(), principal.getUserId());

		int count = this.trustedDeviceService.revokeAllDevices(realm.id(), user.id());
		this.trustedDeviceService.clearCookie(realm, request, response);
		this.auditLogService.record(
				realm.id(),
				user.id(),
				user.username(),
				AuditAction.TRUSTED_DEVICES_REVOKED,
				"USER",
				user.id().toString(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				"count=" + count
		);
		String statusMessage = this.localizer.text("account.trustedDevices.status.revokedAll");
		if (isHtmxRequest(hxRequest)) {
			populateCommon(model, realm, user, "sessions", csrfToken);
			model.addAttribute("trustedDevices", List.of());
			model.addAttribute("trustedDevicesStatusMessage", statusMessage);
			return "pages/account/trustedDevicesSection";
		}
		redirectAttributes.addFlashAttribute("trustedDevicesStatusMessage", statusMessage);
		return "redirect:/realms/" + realm.name() + "/account?tab=sessions";
	}

	@PostMapping("/sessions/{sessionId}/revoke")
	public String revokeSession(
			@PathVariable("sessionId") UUID sessionId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		User user = this.userService.getById(realm.id(), principal.getUserId());

		List<UserSession> ownActive = this.userSessionService.findActiveByUser(realm.id(), user.id());
		boolean ownedByUser = ownActive.stream().anyMatch(s -> s.id().equals(sessionId));
		if (!ownedByUser) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Session not found: " + sessionId);
		}

		try {
			UserSession revoked = this.userSessionService.revokeSession(realm.id(), sessionId);
			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.SESSION_REVOKED,
					"SESSION",
					revoked.id().toString(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					user.username()
			);
			String statusMessage = this.localizer.text("account.sessions.status.revokedOne");
			if (isHtmxRequest(hxRequest)) {
				HttpSession httpSession = request.getSession(false);
				populateCommon(model, realm, user, "sessions", csrfToken);
				model.addAttribute("activeSessions", this.userSessionService.findActiveByUser(realm.id(), user.id()));
				model.addAttribute("currentSessionId", httpSession != null ? httpSession.getId() : "");
				model.addAttribute("sessionsStatusMessage", statusMessage);
				return "pages/account/sessionsSection";
			}
			redirectAttributes.addFlashAttribute("sessionsStatusMessage", statusMessage);
			return "redirect:/realms/" + realm.name() + "/account/sessions";
		}
		catch (UserSessionNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Session not found: " + sessionId, ex);
		}
	}

	@PostMapping("/sessions/revoke-others")
	public String revokeOtherSessions(
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		User user = this.userService.getById(realm.id(), principal.getUserId());
		HttpSession httpSession = request.getSession(false);
		String currentSessionId = httpSession != null ? httpSession.getId() : null;

		this.userSessionService.revokeOtherUserSessions(realm.id(), user.id(), currentSessionId);
		this.auditLogService.record(
				realm.id(),
				user.id(),
				user.username(),
				AuditAction.USER_SESSIONS_REVOKED,
				"USER",
				user.id().toString(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				"other-sessions"
		);

		String statusMessage = this.localizer.text("account.sessions.status.revokedOthers");
		if (isHtmxRequest(hxRequest)) {
			populateCommon(model, realm, user, "sessions", csrfToken);
			model.addAttribute("activeSessions", this.userSessionService.findActiveByUser(realm.id(), user.id()));
			model.addAttribute("currentSessionId", currentSessionId != null ? currentSessionId : "");
			model.addAttribute("sessionsStatusMessage", statusMessage);
			return "pages/account/sessionsSection";
		}
		redirectAttributes.addFlashAttribute("sessionsStatusMessage", statusMessage);
		return "redirect:/realms/" + realm.name() + "/account/sessions";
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
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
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
				populateCommon(model, realm, user, "profile", csrfToken);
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
			populateCommon(model, realm, user, "profile", csrfToken);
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
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		User user = this.userService.getById(realm.id(), principal.getUserId());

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
			populateCommon(model, realm, user, "profile", csrfToken);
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
		populateCommon(model, realm, user, "profile", csrfToken);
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

	private String renderPasswordError(
			Realm realm,
			User user,
			String errorMessage,
			String hxRequest,
			CsrfToken csrfToken,
			Model model
	) {
		populateCommon(model, realm, user, "security", csrfToken);
		model.addAttribute("passwordErrorMessage", errorMessage);
		model.addAttribute("passwordStatusMessage", null);
		model.addAttribute("passwordWarningMessage", null);
		if (isHtmxRequest(hxRequest)) {
			return "pages/account/passwordForm";
		}
		populateMfaAttributes(model, realm, user);
		return "pages/account/security";
	}

	private void populateMfaAttributes(Model model, Realm realm, User user) {
		boolean mfaEnabled = this.totpMfaService.isMfaEnabled(realm.id(), user.id());
		boolean emailMfaEnabled = this.emailMfaService.isEmailMfaUsable(realm, user);
		boolean hasEmail = user.email() != null && !user.email().isBlank();
		boolean emailMfaEligible = hasEmail && user.emailVerified();
		boolean hasAnyEnrolledFactor = this.emailMfaService.hasAnyEnrolledMfaFactor(realm, user);
		boolean mfaRequiredForUser = isMfaRequiredForCurrentUser(realm);
		model.addAttribute("mfaEnabled", mfaEnabled);
		model.addAttribute("mfaSetupRequired", mfaRequiredForUser && !hasAnyEnrolledFactor);
		model.addAttribute("canDisableTotp",
				!mfaRequiredForUser || this.emailMfaService.hasOtherEnrolledMfaFactorExcluding(realm, user, MfaFactorType.TOTP));
		model.addAttribute("emailMfaRealmEnabled", realm.emailMfaEnabled());
		model.addAttribute("emailMfaEnabled", emailMfaEnabled);
		model.addAttribute("emailMfaHasEmail", hasEmail);
		model.addAttribute("emailMfaEligible", emailMfaEligible);
		model.addAttribute("emailMfaMaskedEmail", hasEmail ? EmailMfaService.maskEmail(user.email()) : "");
		model.addAttribute("emailMfaCodeLength", realm.emailMfaCodeLength());
		model.addAttribute("emailMfaCodeLifetimeMinutes", realm.emailMfaCodeLifetimeMinutes());
		model.addAttribute("canDisableEmailMfa",
				!mfaRequiredForUser || this.emailMfaService.hasOtherEnrolledMfaFactorExcluding(realm, user, MfaFactorType.EMAIL));
		model.addAttribute("passkeysEnabled", realm.passkeysEnabled());
		model.addAttribute("passkeys", this.passkeyService.listPasskeys(realm.id(), user.id()));
		model.addAttribute("unusedRecoveryCodes",
				mfaEnabled ? this.totpMfaService.countUnusedRecoveryCodes(realm.id(), user.id()) : 0L);
		if (!model.containsAttribute("mfaSetupData")) {
			model.addAttribute("mfaSetupData",
					!mfaEnabled ? this.totpMfaService.findPendingEnrollment(realm, user).orElse(null) : null);
		}
		if (!model.containsAttribute("oneTimeRecoveryCodes")) {
			model.addAttribute("oneTimeRecoveryCodes", List.of());
		}
		if (!model.containsAttribute("mfaErrorMessage")) {
			model.addAttribute("mfaErrorMessage", null);
		}
		if (!model.containsAttribute("mfaStatusMessage")) {
			model.addAttribute("mfaStatusMessage", null);
		}
		if (!model.containsAttribute("emailMfaErrorMessage")) {
			model.addAttribute("emailMfaErrorMessage", null);
		}
		if (!model.containsAttribute("emailMfaStatusMessage")) {
			model.addAttribute("emailMfaStatusMessage", null);
		}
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

	private static WardenUserDetails requirePrincipalInRealm(Authentication authentication, Realm realm) {
		if (authentication == null || !(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Authentication required");
		}
		if (!realm.id().equals(userDetails.getRealmId())) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Cross-realm account access denied");
		}
		return userDetails;
	}

	private void populateCommon(
			Model model,
			Realm realm,
			User user,
			String activeTab,
			CsrfToken csrfToken
	) {
		model.addAttribute("realm", realm);
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("user", user);
		model.addAttribute("activeTab", activeTab);
		model.addAttribute("csrfHeaderName", csrfToken.getHeaderName());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		boolean adminAccess = canAccessAdminConsole(SecurityContextHolder.getContext().getAuthentication(), realm);
		model.addAttribute("canAccessAdminConsole", adminAccess);
		model.addAttribute("adminConsoleUrl", adminAccess ? resolveAdminConsoleReturnUrl() : "/admin");
	}

	private String resolveAdminConsoleReturnUrl() {
		if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes) {
			HttpSession session = attributes.getRequest().getSession(false);
			if (session != null
					&& session.getAttribute(ADMIN_ACTIVE_REALM_SESSION_ATTRIBUTE) instanceof String storedRealm
					&& !storedRealm.isBlank()) {
				String trimmed = storedRealm.trim();
				Optional<Realm> matched = this.realmService.findByName(trimmed);
				if (matched.isPresent()) {
					String candidate = "/admin/realms/" + matched.get().name();
					String safe = SafeRedirectValidator.sanitizeRelativePath(candidate, "/admin");
					if (safe != null) {
						return safe;
					}
				}
			}
		}
		return "/admin";
	}

	private static boolean isMfaRequiredForCurrentUser(Realm realm) {
		Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
		List<String> authorities = authentication == null
				? List.of()
				: authentication.getAuthorities().stream()
						.map(org.springframework.security.core.GrantedAuthority::getAuthority)
						.toList();
		return realm.isMfaRequiredForRoles(authorities);
	}

	private static boolean canAccessAdminConsole(Authentication authentication, Realm realm) {
		if (authentication == null || !authentication.isAuthenticated() || realm == null || !realm.isMaster()) {
			return false;
		}
		String adminAuthority = "ROLE_" + Role.ADMIN_ROLE_NAME;
		return authentication.getAuthorities().stream()
				.anyMatch(authority -> adminAuthority.equals(authority.getAuthority()));
	}

	private String validateNewPassword(Realm realm, String password, String confirmPassword) {
		if (password == null || password.isBlank()) {
			return this.localizer.text("admin.users.error.passwordRequired");
		}
		if (password.length() > CredentialService.MAX_PASSWORD_LENGTH) {
			return this.localizer.text(
					"admin.users.error.passwordLength",
					realm.passwordMinLength(),
					CredentialService.MAX_PASSWORD_LENGTH
			);
		}
		if (!password.equals(confirmPassword)) {
			return this.localizer.text("admin.users.error.passwordMismatch");
		}
		return null;
	}

	private String resolvePasswordPolicyError(PasswordPolicyViolationException ex) {
		if (ex.getViolations().size() == 1
				&& ex.getViolations().contains(PasswordPolicyViolationException.Violation.TOO_SHORT)) {
			return this.localizer.text(
					"admin.users.error.passwordLength",
					ex.getMinLength(),
					CredentialService.MAX_PASSWORD_LENGTH
			);
		}
		List<String> parts = new ArrayList<>();
		for (PasswordPolicyViolationException.Violation violation : ex.getViolations()) {
			switch (violation) {
				case TOO_SHORT -> parts.add(this.localizer.text("admin.users.error.passwordPolicy.tooShort", ex.getMinLength()));
				case MISSING_UPPERCASE -> parts.add(this.localizer.text("admin.users.error.passwordPolicy.uppercase"));
				case MISSING_LOWERCASE -> parts.add(this.localizer.text("admin.users.error.passwordPolicy.lowercase"));
				case MISSING_DIGIT -> parts.add(this.localizer.text("admin.users.error.passwordPolicy.digit"));
				case MISSING_SPECIAL -> parts.add(this.localizer.text("admin.users.error.passwordPolicy.special"));
			}
		}
		return this.localizer.text("admin.users.error.passwordPolicy.prefix", String.join(", ", parts));
	}

	private static String emptyIfNull(String value) {
		return value != null ? value : "";
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
