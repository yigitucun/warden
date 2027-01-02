package com.yigitucun.warden.registration.web;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

import com.yigitucun.warden.accesscontrol.application.EmailIdentifierNormalizer;
import com.yigitucun.warden.accesscontrol.application.SignupAccessDecision;
import com.yigitucun.warden.accesscontrol.application.SignupBlockedException;
import com.yigitucun.warden.attackprotection.application.AltchaService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.application.BreachedPasswordService;
import com.yigitucun.warden.attackprotection.application.BreachedPasswordService.BreachedPasswordEvaluation;
import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.attackprotection.application.TurnstileService;
import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.HibpFlow;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.web.ClientIpResolver;
import com.yigitucun.warden.attackprotection.application.ClientKeyResolver;
import com.yigitucun.warden.web.SecurityHeaderConstants;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.credential.application.PasswordPolicyViolationException;
import com.yigitucun.warden.email.application.EmailRecipient;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.email.domain.RealmEmailTemplate;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.passwordless.application.PasswordlessAuthService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.AccessMode;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.registration.application.RegistrationService;
import com.yigitucun.warden.token.application.InvalidActionTokenException;
import com.yigitucun.warden.user.application.UserAlreadyExistsException;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenLocalizer;
import com.yigitucun.warden.web.WardenPublicUrl;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
public class RegistrationController {

	private static final String PENDING_VERIFY_EMAIL_ATTR = "WARDEN_PENDING_VERIFY_EMAIL";

	private final RegistrationService registrationService;
	private final IdentityProviderService identityProviderService;
	private final AttackProtectionSettingsService attackProtectionSettingsService;
	private final AttackProtectionPolicyService attackProtectionPolicyService;
	private final TurnstileService turnstileService;
	private final AltchaService altchaService;
	private final BreachedPasswordService breachedPasswordService;
	private final SecurityEventRecorder securityEventRecorder;
	private final EmailTemplateService emailTemplateService;
	private final OAuth2ClientService oauth2ClientService;
	private final WardenLocalizer localizer;
	private final WardenPublicUrl publicUrl;
	private final @Nullable PasswordlessAuthService passwordlessAuthService;

	@Autowired
	public RegistrationController(
			RegistrationService registrationService,
			IdentityProviderService identityProviderService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			TurnstileService turnstileService,
			AltchaService altchaService,
			BreachedPasswordService breachedPasswordService,
			SecurityEventRecorder securityEventRecorder,
			EmailTemplateService emailTemplateService,
			OAuth2ClientService oauth2ClientService,
			WardenLocalizer localizer,
			WardenPublicUrl publicUrl,
			@Nullable PasswordlessAuthService passwordlessAuthService
	) {
		this.registrationService = registrationService;
		this.identityProviderService = identityProviderService;
		this.attackProtectionSettingsService = attackProtectionSettingsService;
		this.attackProtectionPolicyService = attackProtectionPolicyService;
		this.turnstileService = turnstileService;
		this.altchaService = altchaService;
		this.breachedPasswordService = breachedPasswordService;
		this.securityEventRecorder = securityEventRecorder;
		this.emailTemplateService = emailTemplateService;
		this.oauth2ClientService = oauth2ClientService;
		this.localizer = localizer;
		this.publicUrl = publicUrl;
		this.passwordlessAuthService = passwordlessAuthService;
	}

	public RegistrationController(
			RegistrationService registrationService,
			IdentityProviderService identityProviderService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			TurnstileService turnstileService,
			AltchaService altchaService,
			BreachedPasswordService breachedPasswordService,
			SecurityEventRecorder securityEventRecorder,
			EmailTemplateService emailTemplateService,
			OAuth2ClientService oauth2ClientService,
			WardenLocalizer localizer,
			WardenPublicUrl publicUrl
	) {
		this(
				registrationService,
				identityProviderService,
				attackProtectionSettingsService,
				attackProtectionPolicyService,
				turnstileService,
				altchaService,
				breachedPasswordService,
				securityEventRecorder,
				emailTemplateService,
				oauth2ClientService,
				localizer,
				publicUrl,
				null
		);
	}

	@GetMapping("/realms/{realm}/register")
	public String registerForm(CsrfToken csrfToken, HttpServletRequest request, Model model) {
		Realm realm = requireRegistrationEnabled();
		populateRegisterModel(model, realm, csrfToken, request, "", "", "", "", null);
		return "pages/register";
	}

	@PostMapping("/realms/{realm}/register")
	public String register(
			@RequestParam(name = "username", defaultValue = "") String username,
			@RequestParam(name = "email", defaultValue = "") String email,
			@RequestParam(name = "firstName", defaultValue = "") String firstName,
			@RequestParam(name = "lastName", defaultValue = "") String lastName,
			@RequestParam(name = "password", defaultValue = "") String password,
			@RequestParam(name = "confirmPassword", defaultValue = "") String confirmPassword,
			@RequestParam(name = TurnstileService.RESPONSE_PARAM, required = false) String turnstileToken,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = requireRegistrationEnabled();
		String trimmedUsername = username.trim();
		String trimmedEmail = email.trim();
		String trimmedFirstName = firstName.trim();
		String trimmedLastName = lastName.trim();

		String clientKey = ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService);

		String botToken = this.turnstileService.extractToken(request, realm.id());
		TurnstileService.TurnstileVerificationResult botCheck = this.turnstileService.verifyIfRequired(
				realm.id(), TurnstileFlow.SIGNUP, botToken, ClientIpResolver.resolve(request), trimmedUsername, clientKey);
		if (!botCheck.allowed()) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "signup");
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateRegisterModel(model, realm, csrfToken, request,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName,
					this.localizer.text("attackProtection.botCheck.failed"));
			return "pages/register";
		}

		String preValidationError = validatePasswordInput(realm, password, confirmPassword);
		if (preValidationError != null) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "signup");
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateRegisterModel(model, realm, csrfToken, request,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName, preValidationError);
			return "pages/register";
		}

		EmailRecipient signupRecipient = new EmailRecipient(
				trimmedEmail, trimmedUsername, trimmedFirstName, trimmedLastName);
		BreachedPasswordEvaluation hibpResult = this.breachedPasswordService.evaluate(
				realm.id(), password, HibpFlow.SIGNUP, clientKey, signupRecipient);
		if (hibpResult == BreachedPasswordEvaluation.BLOCKED) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "signup");
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateRegisterModel(model, realm, csrfToken, request,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName,
					this.localizer.text("attackProtection.hibp.blocked"));
			return "pages/register";
		}
		if (hibpResult == BreachedPasswordEvaluation.UNAVAILABLE_FAIL_CLOSED) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "signup");
			response.setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
			populateRegisterModel(model, realm, csrfToken, request,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName,
					this.localizer.text("attackProtection.hibp.unavailable"));
			return "pages/register";
		}

		try {
			String baseUrl = this.publicUrl.baseUrl();
			this.registrationService.register(
					realm,
					trimmedUsername,
					trimmedEmail,
					trimmedFirstName,
					trimmedLastName,
					password,
					baseUrl,
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_SUCCESS, clientKey, "signup");
			return completePostRegistrationRedirect(realm, trimmedEmail, hibpResult, request, redirectAttributes);
		}
		catch (SignupBlockedException ex) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "signup");
			HttpStatus status = ex.getDecision() == SignupAccessDecision.BLOCKED_IDENTIFIER
					|| ex.getDecision() == SignupAccessDecision.BLOCKED_NOT_ALLOWLISTED
					? HttpStatus.FORBIDDEN
					: HttpStatus.UNPROCESSABLE_CONTENT;
			response.setStatus(status.value());
			populateRegisterModel(model, realm, csrfToken, request,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName,
					resolveSignupBlockedError(ex.getDecision()));
			return "pages/register";
		}
		catch (UserAlreadyExistsException ex) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "signup");
			RealmAttackProtection attackSettings = this.attackProtectionSettingsService.getOrDefaults(realm.id());
			if (attackSettings.preventUserEnumeration()) {
				return completePostRegistrationRedirect(realm, trimmedEmail, hibpResult, request, redirectAttributes);
			}
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.localizer.text("register.error.alreadyExists");
			populateRegisterModel(model, realm, csrfToken, request,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName, errorMessage);
			return "pages/register";
		}
		catch (PasswordPolicyViolationException ex) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "signup");
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolvePasswordPolicyError(ex);
			populateRegisterModel(model, realm, csrfToken, request,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName, errorMessage);
			return "pages/register";
		}
		catch (IllegalArgumentException ex) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "signup");
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveValidationError(trimmedUsername, trimmedEmail, ex);
			populateRegisterModel(model, realm, csrfToken, request,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName, errorMessage);
			return "pages/register";
		}
	}

	/**
	 * Read-only GET handler so email link scanners and prefetchers never consume an email verification token.
	 */
	@GetMapping("/realms/{realm}/verify-email")
	public String verifyEmailForm(
			@RequestParam(name = "token", defaultValue = "") String token,
			CsrfToken csrfToken,
			HttpServletResponse response,
			Model model
	) {
		applySensitiveHeaders(response);
		Realm realm = RealmContext.current();
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		try {
			this.registrationService.inspectEmailVerificationToken(realm, token);
			model.addAttribute("confirmPending", true);
			model.addAttribute("verified", false);
			model.addAttribute("token", token.trim());
			model.addAttribute("csrfParameterName", csrfToken.getParameterName());
			model.addAttribute("csrfToken", csrfToken.getToken());
		}
		catch (InvalidActionTokenException ex) {
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			model.addAttribute("confirmPending", false);
			model.addAttribute("verified", false);
			model.addAttribute("token", "");
			model.addAttribute("csrfParameterName", "");
			model.addAttribute("csrfToken", "");
		}
		return "pages/verify_email";
	}

	@PostMapping("/realms/{realm}/verify-email")
	public String verifyEmail(
			@RequestParam(name = "token", defaultValue = "") String token,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		applySensitiveHeaders(response);
		Realm realm = RealmContext.current();
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("confirmPending", false);
		model.addAttribute("token", "");
		model.addAttribute("csrfParameterName", "");
		model.addAttribute("csrfToken", "");
		try {
			this.registrationService.verifyEmail(
					realm,
					token,
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			RealmEmailTemplate template = this.emailTemplateService.getOrDefault(
					realm.id(), EmailTemplateKey.VERIFICATION_EMAIL);
			if (template.redirectUrl() != null && !template.redirectUrl().isBlank()
					&& this.emailTemplateService.isAllowedRedirectUrl(realm.id(), template.redirectUrl())) {
				return "redirect:" + template.redirectUrl();
			}
			model.addAttribute("verified", true);
		}
		catch (InvalidActionTokenException ex) {
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			model.addAttribute("verified", false);
		}
		return "pages/verify_email";
	}

	@GetMapping("/realms/{realm}/verify-email/code")
	public String verifyEmailCodeForm(
			@RequestParam(name = "registered", required = false) String registered,
			@RequestParam(name = "error", required = false) String error,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		applySensitiveHeaders(response);
		Realm realm = RealmContext.current();
		if (!realm.emailVerificationCodeEnabled()) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Email verification code is disabled");
		}
		HttpSession session = request.getSession(false);
		String prefillEmail = session != null && session.getAttribute(PENDING_VERIFY_EMAIL_ATTR) instanceof String value
				? value
				: "";
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("email", prefillEmail);
		model.addAttribute("codeLength", PasswordlessAuthService.OTP_LENGTH);
		model.addAttribute("codeLifetimeMinutes", PasswordlessAuthService.VERIFICATION_CODE_LIFETIME_MINUTES);
		model.addAttribute("registered", registered != null);
		model.addAttribute("verified", false);
		model.addAttribute("hasError", error != null);
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		return "pages/verify_email_code";
	}

	@PostMapping("/realms/{realm}/verify-email/code")
	public String verifyEmailCodeSubmit(
			@RequestParam(name = "email", defaultValue = "") String email,
			@RequestParam(name = "code", defaultValue = "") String code,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		applySensitiveHeaders(response);
		Realm realm = RealmContext.current();
		if (!realm.emailVerificationCodeEnabled() || this.passwordlessAuthService == null) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Email verification code is disabled");
		}
		String trimmedEmail = email.trim();
		Optional<User> verified = this.passwordlessAuthService.verifyEmailCode(
				realm,
				trimmedEmail,
				code,
				request.getRemoteAddr(),
				request.getHeader("User-Agent")
		);
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("email", trimmedEmail);
		model.addAttribute("codeLength", PasswordlessAuthService.OTP_LENGTH);
		model.addAttribute("codeLifetimeMinutes", PasswordlessAuthService.VERIFICATION_CODE_LIFETIME_MINUTES);
		model.addAttribute("registered", false);
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());

		if (verified.isEmpty()) {
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			model.addAttribute("verified", false);
			model.addAttribute("hasError", true);
			return "pages/verify_email_code";
		}

		HttpSession session = request.getSession(false);
		if (session != null) {
			session.removeAttribute(PENDING_VERIFY_EMAIL_ATTR);
		}
		RealmEmailTemplate template = this.emailTemplateService.getOrDefault(
				realm.id(), EmailTemplateKey.VERIFICATION_EMAIL);
		if (template.redirectUrl() != null && !template.redirectUrl().isBlank()
				&& this.emailTemplateService.isAllowedRedirectUrl(realm.id(), template.redirectUrl())) {
			return "redirect:" + template.redirectUrl();
		}
		model.addAttribute("verified", true);
		model.addAttribute("hasError", false);
		return "pages/verify_email_code";
	}

	@GetMapping("/realms/{realm}/resend-verification")
	public String resendVerificationForm(
			@RequestParam(name = "sent", required = false) String sent,
			CsrfToken csrfToken,
			HttpServletRequest request,
			Model model
	) {
		Realm realm = RealmContext.current();
		populateResendVerificationModel(model, realm, csrfToken, request, sent != null, null);
		return "pages/resend_verification";
	}

	@PostMapping("/realms/{realm}/resend-verification")
	public String resendVerification(
			@RequestParam(name = "email", defaultValue = "") String email,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		Realm realm = RealmContext.current();
		String botToken = this.turnstileService.extractToken(request, realm.id());
		TurnstileService.TurnstileVerificationResult botCheck = this.turnstileService.verifyIfRequired(
				realm.id(), TurnstileFlow.SIGNUP, botToken, ClientIpResolver.resolve(request), email,
				ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService));
		if (!botCheck.allowed()) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateResendVerificationModel(model, realm, csrfToken, request, false,
					this.localizer.text("attackProtection.botCheck.failed"));
			return "pages/resend_verification";
		}
		this.registrationService.resendVerificationByEmail(realm, email, this.publicUrl.baseUrl());
		return "redirect:/realms/" + realm.name() + "/resend-verification?sent";
	}

	private String completePostRegistrationRedirect(
			Realm realm,
			String trimmedEmail,
			BreachedPasswordEvaluation hibpResult,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		if (hibpResult == BreachedPasswordEvaluation.WARN) {
			redirectAttributes.addFlashAttribute(
					"breachedPasswordWarning",
					this.localizer.text("attackProtection.hibp.warning")
			);
		}
		if (realm.emailVerificationRequired() && realm.emailVerificationCodeEnabled()) {
			String normalized = EmailIdentifierNormalizer.normalizeEmailLenient(trimmedEmail);
			if (normalized != null) {
				request.getSession(true).setAttribute(PENDING_VERIFY_EMAIL_ATTR, normalized);
			}
			if (!realm.emailVerificationLinkEnabled()) {
				return "redirect:/realms/" + realm.name() + "/verify-email/code?registered=verify";
			}
		}
		String query = realm.emailVerificationRequired() ? "?registered=verify" : "?registered";
		return "redirect:/realms/" + realm.name() + "/login" + query;
	}

	private static void applySensitiveHeaders(HttpServletResponse response) {
		response.setHeader("Referrer-Policy", "no-referrer");
		response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
	}

	private static Realm requireRegistrationEnabled() {
		Realm realm = RealmContext.current();
		if (realm.accessMode() != AccessMode.OPEN) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Registration is disabled");
		}
		return realm;
	}

	private void populateResendVerificationModel(
			Model model,
			Realm realm,
			CsrfToken csrfToken,
			HttpServletRequest request,
			boolean sent,
			String errorMessage
	) {
		RealmAttackProtection attackSettings = this.attackProtectionSettingsService.getOrDefaults(realm.id());
		boolean botRequired = this.attackProtectionPolicyService.isTurnstileRequired(
				realm.id(), TurnstileFlow.SIGNUP, ClientIpResolver.resolve(request), null);
		BotDetectionProvider botProvider = botRequired ? attackSettings.botProvider() : null;
		request.setAttribute(SecurityHeaderConstants.BOT_PROVIDER_ATTRIBUTE, botProvider);
		request.setAttribute(SecurityHeaderConstants.TURNSTILE_REQUIRED_ATTRIBUTE, botProvider == BotDetectionProvider.TURNSTILE);
		String altchaChallengeJson = (botProvider == BotDetectionProvider.ALTCHA)
				? this.altchaService.serializeChallengeJson(
						this.altchaService.generateChallenge(realm.id(), TurnstileFlow.SIGNUP, attackSettings))
				: null;

		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("sent", sent);
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("turnstileRequired", botRequired);
		model.addAttribute("turnstileSiteKey", botRequired ? attackSettings.turnstileSiteKey() : null);
		model.addAttribute("turnstileAction", TurnstileFlow.SIGNUP.actionName());
		model.addAttribute("botProvider", botProvider);
		model.addAttribute("altchaChallengeJson", altchaChallengeJson);
	}

	private String resolveSignupBlockedError(SignupAccessDecision decision) {
		return switch (decision) {
			case BLOCKED_IDENTIFIER -> this.localizer.text("register.error.blockedIdentifier");
			case BLOCKED_DISPOSABLE -> this.localizer.text("register.error.disposableEmail");
			case BLOCKED_SUBADDRESS -> this.localizer.text("register.error.subaddressNotAllowed");
			case BLOCKED_NOT_ALLOWLISTED -> this.localizer.text("register.error.notAllowlisted");
			default -> this.localizer.text("register.error.blockedIdentifier");
		};
	}

	private void populateRegisterModel(
			Model model,
			Realm realm,
			CsrfToken csrfToken,
			HttpServletRequest request,
			String username,
			String email,
			String firstName,
			String lastName,
			String errorMessage
	) {
		RealmAttackProtection attackSettings = this.attackProtectionSettingsService.getOrDefaults(realm.id());
		boolean botRequired = this.attackProtectionPolicyService.isTurnstileRequired(
				realm.id(), TurnstileFlow.SIGNUP, ClientIpResolver.resolve(request), username);
		BotDetectionProvider botProvider = botRequired ? attackSettings.botProvider() : null;
		request.setAttribute(SecurityHeaderConstants.BOT_PROVIDER_ATTRIBUTE, botProvider);
		request.setAttribute(SecurityHeaderConstants.TURNSTILE_REQUIRED_ATTRIBUTE, botProvider == BotDetectionProvider.TURNSTILE);
		String altchaChallengeJson = (botProvider == BotDetectionProvider.ALTCHA)
				? this.altchaService.serializeChallengeJson(this.altchaService.generateChallenge(realm.id(), TurnstileFlow.SIGNUP, attackSettings))
				: null;

		model.addAttribute("realm", realm);
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("username", username);
		model.addAttribute("email", email);
		model.addAttribute("firstName", firstName);
		model.addAttribute("lastName", lastName);
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("identityProviders", this.identityProviderService.findEnabledByRealm(realm.id()));
		model.addAttribute("turnstileRequired", botRequired);
		model.addAttribute("turnstileSiteKey", botRequired ? attackSettings.turnstileSiteKey() : null);
		model.addAttribute("turnstileAction", TurnstileFlow.SIGNUP.actionName());
		model.addAttribute("botProvider", botProvider);
		model.addAttribute("altchaChallengeJson", altchaChallengeJson);
	}

	private String validatePasswordInput(Realm realm, String password, String confirmPassword) {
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

	private String resolveValidationError(String trimmedUsername, String trimmedEmail, IllegalArgumentException ex) {
		if (trimmedUsername.isEmpty()) {
			return this.localizer.text("admin.users.error.usernameRequired");
		}
		if (trimmedEmail.isEmpty()) {
			return this.localizer.text("register.error.emailRequired");
		}
		String message = ex.getMessage();
		if (message != null && message.toLowerCase(Locale.ROOT).contains("email")) {
			return this.localizer.text("admin.users.error.emailInvalid");
		}
		return this.localizer.text("admin.users.error.usernameInvalid");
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

}
