package com.yigitucun.warden.passwordless.web;

import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.util.Optional;

import com.yigitucun.warden.accesscontrol.application.EmailIdentifierNormalizer;
import com.yigitucun.warden.attackprotection.application.AltchaService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.attackprotection.application.TurnstileService;
import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.attackprotection.web.ClientIpResolver;
import com.yigitucun.warden.attackprotection.web.ClientKeyResolver;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.EffectiveClientConnections;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService.ResolvedOrganizationAuthContext;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.passwordless.application.PasswordlessAuthService;
import com.yigitucun.warden.passwordless.domain.PasswordlessChallengePurpose;
import com.yigitucun.warden.passwordless.domain.PendingPasswordlessLogin;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.application.LoginCompletionResult;
import com.yigitucun.warden.security.application.LoginCompletionService;
import com.yigitucun.warden.security.application.SafeRedirectValidator;
import com.yigitucun.warden.security.domain.PendingHomeRealmLogin;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.security.infrastructure.WardenCspHeaderWriter;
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

@Controller
public class PasswordlessLoginController {

	private final PasswordlessAuthService passwordlessAuthService;
	private final LoginCompletionService loginCompletionService;
	private final AttackProtectionSettingsService attackProtectionSettingsService;
	private final AttackProtectionPolicyService attackProtectionPolicyService;
	private final TurnstileService turnstileService;
	private final AltchaService altchaService;
	private final AuditLogService auditLogService;
	private final SecurityEventRecorder securityEventRecorder;
	private final OAuth2ClientService oauth2ClientService;
	private final @Nullable ClientConnectionService clientConnectionService;
	private final @Nullable OrganizationAuthContextService organizationAuthContextService;
	private final @Nullable OrganizationLookup organizationLookup;
	private final WardenLocalizer localizer;
	private final WardenPublicUrl publicUrl;
	private final Clock clock;

	public PasswordlessLoginController(
			PasswordlessAuthService passwordlessAuthService,
			LoginCompletionService loginCompletionService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			TurnstileService turnstileService,
			AltchaService altchaService,
			AuditLogService auditLogService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			WardenLocalizer localizer,
			WardenPublicUrl publicUrl
	) {
		this(
				passwordlessAuthService,
				loginCompletionService,
				attackProtectionSettingsService,
				attackProtectionPolicyService,
				turnstileService,
				altchaService,
				auditLogService,
				securityEventRecorder,
				oauth2ClientService,
				null,
				null,
				null,
				localizer,
				publicUrl,
				Clock.systemUTC()
		);
	}

	@Autowired
	public PasswordlessLoginController(
			PasswordlessAuthService passwordlessAuthService,
			LoginCompletionService loginCompletionService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			TurnstileService turnstileService,
			AltchaService altchaService,
			AuditLogService auditLogService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			@Nullable ClientConnectionService clientConnectionService,
			@Nullable OrganizationAuthContextService organizationAuthContextService,
			@Nullable OrganizationLookup organizationLookup,
			WardenLocalizer localizer,
			WardenPublicUrl publicUrl
	) {
		this(
				passwordlessAuthService,
				loginCompletionService,
				attackProtectionSettingsService,
				attackProtectionPolicyService,
				turnstileService,
				altchaService,
				auditLogService,
				securityEventRecorder,
				oauth2ClientService,
				clientConnectionService,
				organizationAuthContextService,
				organizationLookup,
				localizer,
				publicUrl,
				Clock.systemUTC()
		);
	}

	PasswordlessLoginController(
			PasswordlessAuthService passwordlessAuthService,
			LoginCompletionService loginCompletionService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			TurnstileService turnstileService,
			AltchaService altchaService,
			AuditLogService auditLogService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			WardenLocalizer localizer,
			WardenPublicUrl publicUrl,
			Clock clock
	) {
		this(
				passwordlessAuthService,
				loginCompletionService,
				attackProtectionSettingsService,
				attackProtectionPolicyService,
				turnstileService,
				altchaService,
				auditLogService,
				securityEventRecorder,
				oauth2ClientService,
				null,
				null,
				null,
				localizer,
				publicUrl,
				clock
		);
	}

	PasswordlessLoginController(
			PasswordlessAuthService passwordlessAuthService,
			LoginCompletionService loginCompletionService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			TurnstileService turnstileService,
			AltchaService altchaService,
			AuditLogService auditLogService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			@Nullable ClientConnectionService clientConnectionService,
			@Nullable OrganizationAuthContextService organizationAuthContextService,
			@Nullable OrganizationLookup organizationLookup,
			WardenLocalizer localizer,
			WardenPublicUrl publicUrl,
			Clock clock
	) {
		this.passwordlessAuthService = passwordlessAuthService;
		this.loginCompletionService = loginCompletionService;
		this.attackProtectionSettingsService = attackProtectionSettingsService;
		this.attackProtectionPolicyService = attackProtectionPolicyService;
		this.turnstileService = turnstileService;
		this.altchaService = altchaService;
		this.auditLogService = auditLogService;
		this.securityEventRecorder = securityEventRecorder;
		this.oauth2ClientService = oauth2ClientService;
		this.clientConnectionService = clientConnectionService;
		this.organizationAuthContextService = organizationAuthContextService;
		this.organizationLookup = organizationLookup;
		this.localizer = localizer;
		this.publicUrl = publicUrl;
		this.clock = clock;
	}

	@GetMapping("/realms/{realm}/login/email")
	public String requestForm(
			@RequestParam(name = "method", required = false) String methodParam,
			@RequestParam(name = "sent", required = false) String sentParam,
			CsrfToken csrfToken,
			HttpServletRequest request,
			Model model
	) {
		Realm realm = requirePasswordlessEnabled();
		String connectionError = checkLocalDatabaseConnectionAllowed(realm, request, false);
		if (connectionError != null) {
			clearPending(request.getSession(false));
			return "redirect:/realms/" + realm.name() + "/login?error=" + connectionError;
		}
		String selectedMethod = resolveMethod(realm, methodParam);
		String prefilledEmail = resolvePrefilledEmailFromHrd(request.getSession(false), realm);
		populateRequestModel(model, realm, csrfToken, request, selectedMethod, prefilledEmail,
				"magic_link".equals(sentParam), null);
		return "pages/login_email";
	}

	@PostMapping("/realms/{realm}/login/email")
	public String submitRequest(
			@RequestParam(name = "email", defaultValue = "") String email,
			@RequestParam(name = "method", required = false) String methodParam,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		Realm realm = requirePasswordlessEnabled();
		String connectionError = checkLocalDatabaseConnectionAllowed(realm, request, true);
		if (connectionError != null) {
			clearPending(request.getSession(false));
			return "redirect:/realms/" + realm.name() + "/login?error=" + connectionError;
		}
		String selectedMethod = resolveMethod(realm, methodParam);
		String trimmedEmail = email.trim();
		String clientKey = ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService);

		String botToken = this.turnstileService.extractToken(request, realm.id());
		TurnstileService.TurnstileVerificationResult botCheck = this.turnstileService.verifyIfRequired(
				realm.id(), TurnstileFlow.LOGIN, botToken, ClientIpResolver.resolve(request), trimmedEmail, clientKey);
		if (!botCheck.allowed()) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateRequestModel(model, realm, csrfToken, request, selectedMethod, trimmedEmail, false,
					this.localizer.text("attackProtection.botCheck.failed"));
			return "pages/login_email";
		}

		String normalizedEmail = EmailIdentifierNormalizer.normalizeEmailLenient(trimmedEmail);
		if (normalizedEmail == null) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateRequestModel(model, realm, csrfToken, request, selectedMethod, trimmedEmail, false,
					this.localizer.text("admin.users.error.emailInvalid"));
			return "pages/login_email";
		}

		if ("magic_link".equals(selectedMethod)) {
			this.passwordlessAuthService.requestMagicLinkLogin(
					realm,
					normalizedEmail,
					this.publicUrl.baseUrl(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			// Always return the same neutral confirmation page regardless of account existence.
			return "redirect:/realms/" + realm.name() + "/login/email?method=magic_link&sent=magic_link";
		}

		this.passwordlessAuthService.requestEmailOtpLogin(
				realm,
				normalizedEmail,
				request.getRemoteAddr(),
				request.getHeader("User-Agent")
		);
		HttpSession session = request.getSession(true);
		session.setAttribute(
				PendingPasswordlessLogin.SESSION_ATTRIBUTE,
				PendingPasswordlessLogin.create(
						realm.id(),
						realm.name(),
						normalizedEmail,
						PasswordlessAuthService.maskEmail(normalizedEmail),
						Instant.now(this.clock)
				)
		);
		// Always redirect to the OTP entry screen regardless of account existence (no enumeration).
		return "redirect:/realms/" + realm.name() + "/login/email/verify?sent";
	}

	@GetMapping("/realms/{realm}/login/email/verify")
	public String verifyOtpForm(
			@RequestParam(name = "error", required = false) String error,
			@RequestParam(name = "sent", required = false) String sent,
			CsrfToken csrfToken,
			HttpServletRequest request,
			Model model
	) {
		Realm realm = requireEmailOtpEnabled();
		String connectionError = checkLocalDatabaseConnectionAllowed(realm, request, false);
		if (connectionError != null) {
			clearPending(request.getSession(false));
			return "redirect:/realms/" + realm.name() + "/login?error=" + connectionError;
		}
		PendingPasswordlessLogin pending = getPendingForRealm(request.getSession(false), realm);
		if (pending == null || pending.isExpired(Instant.now(this.clock))) {
			clearPending(request.getSession(false));
			return "redirect:/realms/" + realm.name() + "/login/email?method=otp";
		}

		long cooldown = this.passwordlessAuthService.cooldownRemainingSeconds(
				realm.id(), PasswordlessChallengePurpose.LOGIN_EMAIL_OTP, pending.email());
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("maskedEmail", pending.maskedEmail());
		model.addAttribute("codeLength", PasswordlessAuthService.OTP_LENGTH);
		model.addAttribute("codeLifetimeMinutes", PasswordlessAuthService.OTP_LIFETIME_MINUTES);
		model.addAttribute("resendCooldownSeconds", cooldown);
		model.addAttribute("sent", sent != null);
		model.addAttribute("hasError", error != null);
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		return "pages/login_email_otp";
	}

	@PostMapping("/realms/{realm}/login/email/verify")
	public void verifyOtpSubmit(
			@RequestParam(name = "code", defaultValue = "") String code,
			HttpServletRequest request,
			HttpServletResponse response
	) throws IOException {
		Realm realm = requireEmailOtpEnabled();
		HttpSession session = request.getSession(false);
		String connectionError = checkLocalDatabaseConnectionAllowed(realm, request, true);
		if (connectionError != null) {
			clearPending(session);
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login?error=" + connectionError);
			return;
		}
		PendingPasswordlessLogin pending = getPendingForRealm(session, realm);
		if (pending == null || pending.isExpired(Instant.now(this.clock))) {
			clearPending(session);
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login/email?method=otp");
			return;
		}

		Optional<User> verifiedOpt = this.passwordlessAuthService.verifyEmailOtpLogin(
				realm,
				pending.email(),
				code,
				request.getRemoteAddr(),
				request.getHeader("User-Agent")
		);
		if (verifiedOpt.isEmpty()) {
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login/email/verify?error");
			return;
		}

		clearPending(session);
		completePasswordlessLogin(
				realm,
				verifiedOpt.get(),
				"email_otp",
				PendingMfaAuthentication.PrimaryAuthMethod.EMAIL_OTP,
				request,
				response
		);
	}

	@PostMapping("/realms/{realm}/login/email/resend")
	public String resendOtp(HttpServletRequest request) {
		Realm realm = requireEmailOtpEnabled();
		HttpSession session = request.getSession(false);
		String connectionError = checkLocalDatabaseConnectionAllowed(realm, request, true);
		if (connectionError != null) {
			clearPending(session);
			return "redirect:/realms/" + realm.name() + "/login?error=" + connectionError;
		}
		PendingPasswordlessLogin pending = getPendingForRealm(session, realm);
		if (pending == null || pending.isExpired(Instant.now(this.clock))) {
			clearPending(session);
			return "redirect:/realms/" + realm.name() + "/login/email?method=otp";
		}
		this.passwordlessAuthService.requestEmailOtpLogin(
				realm,
				pending.email(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent")
		);
		return "redirect:/realms/" + realm.name() + "/login/email/verify?sent";
	}

	/**
	 * Read-only GET handler so email link scanners and prefetchers (e.g., Outlook Safe Links)
	 * never consume the single-use magic link token.
	 */
	@GetMapping("/realms/{realm}/login/magic")
	public String magicLinkConfirm(
			@RequestParam(name = "token", defaultValue = "") String token,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		applySensitiveHeaders(response);
		Realm realm = requireMagicLinkEnabled();
		String connectionError = checkLocalDatabaseConnectionAllowed(realm, request, false);
		if (connectionError != null) {
			clearPending(request.getSession(false));
			return "redirect:/realms/" + realm.name() + "/login?error=" + connectionError;
		}
		boolean valid = this.passwordlessAuthService.isMagicLinkTokenValid(realm, token);
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("valid", valid);
		model.addAttribute("token", valid ? token.trim() : "");
		model.addAttribute("csrfParameterName", valid ? csrfToken.getParameterName() : "");
		model.addAttribute("csrfToken", valid ? csrfToken.getToken() : "");
		if (!valid) {
			response.setStatus(HttpStatus.BAD_REQUEST.value());
		}
		return "pages/login_magic_confirm";
	}

	@PostMapping("/realms/{realm}/login/magic")
	public String magicLinkConsume(
			@RequestParam(name = "token", defaultValue = "") String token,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) throws IOException {
		applySensitiveHeaders(response);
		Realm realm = requireMagicLinkEnabled();
		String connectionError = checkLocalDatabaseConnectionAllowed(realm, request, true);
		if (connectionError != null) {
			clearPending(request.getSession(false));
			return "redirect:/realms/" + realm.name() + "/login?error=" + connectionError;
		}
		Optional<User> verifiedOpt = this.passwordlessAuthService.consumeMagicLinkLogin(
				realm,
				token,
				request.getRemoteAddr(),
				request.getHeader("User-Agent")
		);
		if (verifiedOpt.isEmpty()) {
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			model.addAttribute("realmName", realm.name());
			model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
			model.addAttribute("valid", false);
			model.addAttribute("token", "");
			model.addAttribute("csrfParameterName", "");
			model.addAttribute("csrfToken", "");
			return "pages/login_magic_confirm";
		}

		completePasswordlessLogin(
				realm,
				verifiedOpt.get(),
				"magic_link",
				PendingMfaAuthentication.PrimaryAuthMethod.MAGIC_LINK,
				request,
				response
		);
		return null;
	}

	/**
	 * Completes login via the real Spring Security pipeline while preserving MFA policy enforcement.
	 * Passes {@code mfaSatisfied = false, checkMfaEnrollment = true} so TOTP or other enrolled MFA
	 * factors cannot be silently bypassed by email OTP or magic link alone, and {@code MfaPolicy.ALWAYS}
	 * continues to enforce enrollment or step-up.
	 */
	private void completePasswordlessLogin(
			Realm realm,
			User user,
			String method,
			PendingMfaAuthentication.PrimaryAuthMethod primaryAuthMethod,
			HttpServletRequest request,
			HttpServletResponse response
	) throws IOException {
		String clientKey = ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService);
		LoginCompletionResult result = this.loginCompletionService.completeUserLogin(
				realm, user, false, true, primaryAuthMethod, null, request, response);

		if (!result.isDenied()) {
			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.PASSWORDLESS_LOGIN_SUCCESS,
					"USER",
					user.id().toString(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					"method=" + method + ",status=" + result.status().name()
			);
			if (result.status() == LoginCompletionResult.Status.AUTHENTICATED
					|| result.status() == LoginCompletionResult.Status.MFA_ENROLLMENT_REQUIRED) {
				this.auditLogService.record(
						realm.id(),
						user.id(),
						user.username(),
						AuditAction.LOGIN_SUCCESS,
						"USER",
						user.id().toString(),
						request.getRemoteAddr(),
						request.getHeader("User-Agent"),
						"method=" + method
				);
				if (this.securityEventRecorder != null) {
					this.securityEventRecorder.recordEvent(
							realm.id(), SecurityEventType.LOGIN_SUCCESS, clientKey, "passwordless_" + method);
				}
			}
		}

		String redirectTarget = SafeRedirectValidator.resolvePostLoginRedirect(
				result.targetUrl(),
				result.externalRedirect(),
				request.getContextPath() + "/"
		);
		response.sendRedirect(redirectTarget);
	}

	private void populateRequestModel(
			Model model,
			Realm realm,
			CsrfToken csrfToken,
			HttpServletRequest request,
			String selectedMethod,
			String email,
			boolean magicLinkSent,
			String errorMessage
	) {
		RealmAttackProtection attackSettings = this.attackProtectionSettingsService.getOrDefaults(realm.id());
		boolean botRequired = this.attackProtectionPolicyService.isTurnstileRequired(
				realm.id(), TurnstileFlow.LOGIN, ClientIpResolver.resolve(request), null);
		BotDetectionProvider botProvider = botRequired ? attackSettings.botProvider() : null;
		request.setAttribute(WardenCspHeaderWriter.BOT_PROVIDER_ATTRIBUTE, botProvider);
		request.setAttribute(WardenCspHeaderWriter.TURNSTILE_REQUIRED_ATTRIBUTE, botProvider == BotDetectionProvider.TURNSTILE);
		String altchaChallengeJson = (botProvider == BotDetectionProvider.ALTCHA)
				? this.altchaService.serializeChallengeJson(
						this.altchaService.generateChallenge(realm.id(), TurnstileFlow.LOGIN, attackSettings))
				: null;

		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("otpEnabled", realm.passwordlessEmailOtpEnabled());
		model.addAttribute("magicLinkEnabled", realm.passwordlessMagicLinkEnabled());
		model.addAttribute("selectedMethod", selectedMethod);
		model.addAttribute("email", email);
		model.addAttribute("magicLinkSent", magicLinkSent);
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("turnstileRequired", botRequired);
		model.addAttribute("turnstileSiteKey", botRequired ? attackSettings.turnstileSiteKey() : null);
		model.addAttribute("turnstileAction", TurnstileFlow.LOGIN.actionName());
		model.addAttribute("botProvider", botProvider);
		model.addAttribute("altchaChallengeJson", altchaChallengeJson);
	}

	private @Nullable String checkLocalDatabaseConnectionAllowed(
			Realm realm,
			HttpServletRequest request,
			boolean recordFailureAudit
	) {
		if (this.clientConnectionService == null) {
			return null;
		}
		String pendingClientId = ClientKeyResolver.resolvePendingOAuth2ClientId(request, realm.name());
		ResolvedOrganizationAuthContext orgContext = this.organizationAuthContextService != null
				? this.organizationAuthContextService.resolveForClient(realm, request, pendingClientId)
				: null;
		if (pendingClientId == null
				&& (orgContext == null || orgContext.status() == ResolvedOrganizationAuthContext.Status.NONE)) {
			return null;
		}
		if (orgContext != null && (orgContext.isDenied() || orgContext.requiresDiscovery())) {
			if (recordFailureAudit) {
				this.auditLogService.record(
						realm.id(),
						null,
						null,
						AuditAction.LOGIN_FAILURE,
						"ORGANIZATION",
						pendingClientId,
						request.getRemoteAddr(),
						request.getHeader("User-Agent"),
						"reason=organization_access_denied, method=passwordless"
				);
			}
			return "organization";
		}
		EffectiveClientConnections policy =
				this.clientConnectionService.resolveEffectivePolicy(realm, pendingClientId);
		if (orgContext != null && orgContext.isActive() && this.organizationLookup != null) {
			policy = this.organizationLookup.intersectOrganizationConnections(
					realm, orgContext.organization().id(), policy);
		}
		if (!policy.passwordAllowed()) {
			if (recordFailureAudit) {
				String resourceId = policy.registeredClientId() != null
						? policy.registeredClientId().toString()
						: (orgContext != null && orgContext.isActive()
								? orgContext.organization().publicId()
								: pendingClientId);
				this.auditLogService.record(
						realm.id(),
						null,
						null,
						AuditAction.LOGIN_FAILURE,
						"CLIENT",
						resourceId,
						request.getRemoteAddr(),
						request.getHeader("User-Agent"),
						"reason=connection_disabled, method=passwordless, clientId=" + pendingClientId
				);
				if (this.securityEventRecorder != null) {
					this.securityEventRecorder.recordEvent(
							realm.id(),
							SecurityEventType.LOGIN_FAILURE,
							pendingClientId,
							"passwordless_disabled"
					);
				}
			}
			return "connection_disabled";
		}
		return null;
	}

	private static String resolveMethod(Realm realm, String methodParam) {
		if ("magic_link".equalsIgnoreCase(methodParam) && realm.passwordlessMagicLinkEnabled()) {
			return "magic_link";
		}
		if ("otp".equalsIgnoreCase(methodParam) && realm.passwordlessEmailOtpEnabled()) {
			return "otp";
		}
		return realm.passwordlessEmailOtpEnabled() ? "otp" : "magic_link";
	}

	private static Realm requirePasswordlessEnabled() {
		Realm realm = RealmContext.current();
		if (!realm.isPasswordlessEmailEnabled()) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Passwordless email login is disabled");
		}
		return realm;
	}

	private static Realm requireEmailOtpEnabled() {
		Realm realm = RealmContext.current();
		if (!realm.passwordlessEmailOtpEnabled()) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Passwordless email OTP login is disabled");
		}
		return realm;
	}

	private static Realm requireMagicLinkEnabled() {
		Realm realm = RealmContext.current();
		if (!realm.passwordlessMagicLinkEnabled()) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Passwordless magic link login is disabled");
		}
		return realm;
	}

	private String resolvePrefilledEmailFromHrd(HttpSession session, Realm realm) {
		if (session == null || realm == null) {
			return "";
		}
		Object attr = session.getAttribute(PendingHomeRealmLogin.SESSION_ATTRIBUTE);
		if (attr instanceof PendingHomeRealmLogin pending
				&& realm.id().equals(pending.realmId())
				&& !pending.isExpired(Instant.now(this.clock))
				&& pending.loginHint() != null
				&& !pending.loginHint().isBlank()) {
			return pending.loginHint();
		}
		return "";
	}

	private static PendingPasswordlessLogin getPendingForRealm(HttpSession session, Realm realm) {
		if (session == null || realm == null) {
			return null;
		}
		Object attr = session.getAttribute(PendingPasswordlessLogin.SESSION_ATTRIBUTE);
		if (!(attr instanceof PendingPasswordlessLogin pending)) {
			return null;
		}
		return realm.id().equals(pending.realmId()) ? pending : null;
	}

	private static void clearPending(HttpSession session) {
		if (session != null) {
			session.removeAttribute(PendingPasswordlessLogin.SESSION_ATTRIBUTE);
		}
	}

	private static void applySensitiveHeaders(HttpServletResponse response) {
		response.setHeader("Referrer-Policy", "no-referrer");
		response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
	}

}
