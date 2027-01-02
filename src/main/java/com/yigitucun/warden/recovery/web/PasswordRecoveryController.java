package com.yigitucun.warden.recovery.web;

import java.util.ArrayList;
import java.util.List;

import com.yigitucun.warden.attackprotection.application.AltchaService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.application.BreachedPasswordService;
import com.yigitucun.warden.attackprotection.application.BreachedPasswordService.BreachedPasswordEvaluation;
import com.yigitucun.warden.attackprotection.application.TurnstileService;
import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.HibpFlow;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.web.ClientIpResolver;
import com.yigitucun.warden.attackprotection.application.ClientKeyResolver;
import com.yigitucun.warden.web.SecurityHeaderConstants;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.credential.application.PasswordPolicyViolationException;
import com.yigitucun.warden.credential.application.PasswordReuseException;
import com.yigitucun.warden.email.application.EmailRecipient;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.email.domain.RealmEmailTemplate;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.recovery.application.PasswordRecoveryService;
import com.yigitucun.warden.token.application.InvalidActionTokenException;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenLocalizer;
import com.yigitucun.warden.web.WardenPublicUrl;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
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
public class PasswordRecoveryController {

	private final PasswordRecoveryService passwordRecoveryService;
	private final AttackProtectionSettingsService attackProtectionSettingsService;
	private final AttackProtectionPolicyService attackProtectionPolicyService;
	private final TurnstileService turnstileService;
	private final AltchaService altchaService;
	private final BreachedPasswordService breachedPasswordService;
	private final EmailTemplateService emailTemplateService;
	private final OAuth2ClientService oauth2ClientService;
	private final WardenLocalizer localizer;
	private final WardenPublicUrl publicUrl;

	public PasswordRecoveryController(
			PasswordRecoveryService passwordRecoveryService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			TurnstileService turnstileService,
			AltchaService altchaService,
			BreachedPasswordService breachedPasswordService,
			EmailTemplateService emailTemplateService,
			OAuth2ClientService oauth2ClientService,
			WardenLocalizer localizer,
			WardenPublicUrl publicUrl
	) {
		this.passwordRecoveryService = passwordRecoveryService;
		this.attackProtectionSettingsService = attackProtectionSettingsService;
		this.attackProtectionPolicyService = attackProtectionPolicyService;
		this.turnstileService = turnstileService;
		this.altchaService = altchaService;
		this.breachedPasswordService = breachedPasswordService;
		this.emailTemplateService = emailTemplateService;
		this.oauth2ClientService = oauth2ClientService;
		this.localizer = localizer;
		this.publicUrl = publicUrl;
	}

	@GetMapping("/realms/{realm}/forgot-password")
	public String forgotPasswordForm(
			@RequestParam(name = "sent", required = false) String sent,
			CsrfToken csrfToken,
			HttpServletRequest request,
			Model model
	) {
		Realm realm = requirePasswordResetEnabled();
		populateForgotModel(model, realm, csrfToken, request, sent != null, null);
		return "pages/forgot_password";
	}

	@PostMapping("/realms/{realm}/forgot-password")
	public String requestPasswordReset(
			@RequestParam(name = "email", defaultValue = "") String email,
			@RequestParam(name = TurnstileService.RESPONSE_PARAM, required = false) String turnstileToken,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		Realm realm = requirePasswordResetEnabled();
		String botToken = this.turnstileService.extractToken(request, realm.id());
		TurnstileService.TurnstileVerificationResult botCheck = this.turnstileService.verifyIfRequired(
				realm.id(), TurnstileFlow.PASSWORD_RESET, botToken, ClientIpResolver.resolve(request), email,
				ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService));
		if (!botCheck.allowed()) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateForgotModel(model, realm, csrfToken, request, false,
					this.localizer.text("attackProtection.botCheck.failed"));
			return "pages/forgot_password";
		}

		String baseUrl = this.publicUrl.baseUrl();
		this.passwordRecoveryService.requestPasswordReset(
				realm,
				email,
				baseUrl,
				request.getRemoteAddr(),
				request.getHeader("User-Agent")
		);
		return "redirect:/realms/" + realm.name() + "/forgot-password?sent";
	}

	@GetMapping("/realms/{realm}/reset-password")
	public String resetPasswordForm(
			@RequestParam(name = "token", defaultValue = "") String token,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		applySensitiveHeaders(response);
		Realm realm = requirePasswordResetEnabled();
		try {
			this.passwordRecoveryService.verifyResetToken(realm, token);
			populateResetModel(model, realm, csrfToken, request, token.trim(), true, null);
		}
		catch (InvalidActionTokenException ex) {
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			populateResetModel(model, realm, csrfToken, request, "", false, null);
		}
		return "pages/reset_password";
	}

	@PostMapping("/realms/{realm}/reset-password")
	public String completePasswordReset(
			@RequestParam(name = "token", defaultValue = "") String token,
			@RequestParam(name = "password", defaultValue = "") String password,
			@RequestParam(name = "confirmPassword", defaultValue = "") String confirmPassword,
			@RequestParam(name = TurnstileService.RESPONSE_PARAM, required = false) String turnstileToken,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		applySensitiveHeaders(response);
		Realm realm = requirePasswordResetEnabled();
		String trimmedToken = token.trim();

		User resetUser;
		try {
			resetUser = this.passwordRecoveryService.findUserForResetToken(realm, trimmedToken).orElse(null);
		}
		catch (InvalidActionTokenException ex) {
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			populateResetModel(model, realm, csrfToken, request, "", false, null);
			return "pages/reset_password";
		}

		String clientKey = ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService);
		String botToken = this.turnstileService.extractToken(request, realm.id());
		TurnstileService.TurnstileVerificationResult botCheck = this.turnstileService.verifyIfRequired(
				realm.id(), TurnstileFlow.PASSWORD_RESET, botToken, ClientIpResolver.resolve(request), null, clientKey);
		if (!botCheck.allowed()) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateResetModel(model, realm, csrfToken, request, trimmedToken, true,
					this.localizer.text("attackProtection.botCheck.failed"));
			return "pages/reset_password";
		}

		String validationError = validatePasswordInput(realm, password, confirmPassword);
		if (validationError != null) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateResetModel(model, realm, csrfToken, request, trimmedToken, true, validationError);
			return "pages/reset_password";
		}

		BreachedPasswordEvaluation hibpResult = this.breachedPasswordService.evaluate(
				realm.id(), password, HibpFlow.PASSWORD_RESET, clientKey, EmailRecipient.fromUser(resetUser));
		if (hibpResult == BreachedPasswordEvaluation.BLOCKED) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateResetModel(model, realm, csrfToken, request, trimmedToken, true,
					this.localizer.text("attackProtection.hibp.blocked"));
			return "pages/reset_password";
		}
		if (hibpResult == BreachedPasswordEvaluation.UNAVAILABLE_FAIL_CLOSED) {
			response.setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
			populateResetModel(model, realm, csrfToken, request, trimmedToken, true,
					this.localizer.text("attackProtection.hibp.unavailable"));
			return "pages/reset_password";
		}

		try {
			this.passwordRecoveryService.completePasswordReset(
					realm,
					trimmedToken,
					password,
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			if (hibpResult == BreachedPasswordEvaluation.WARN) {
				redirectAttributes.addFlashAttribute(
						"breachedPasswordWarning",
						this.localizer.text("attackProtection.hibp.warning")
				);
				return "redirect:/realms/" + realm.name() + "/login?reset";
			}
			RealmEmailTemplate template = this.emailTemplateService.getOrDefault(
					realm.id(), EmailTemplateKey.PASSWORD_RESET);
			if (template.redirectUrl() != null && !template.redirectUrl().isBlank()
					&& this.emailTemplateService.isAllowedRedirectUrl(realm.id(), template.redirectUrl())) {
				return "redirect:" + template.redirectUrl();
			}
			return "redirect:/realms/" + realm.name() + "/login?reset";
		}
		catch (PasswordReuseException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateResetModel(model, realm, csrfToken, request, trimmedToken, true,
					this.localizer.text("account.security.error.passwordReused", ex.getHistoryCount()));
			return "pages/reset_password";
		}
		catch (PasswordPolicyViolationException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateResetModel(model, realm, csrfToken, request, trimmedToken, true, resolvePasswordPolicyError(ex));
			return "pages/reset_password";
		}
		catch (InvalidActionTokenException ex) {
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			populateResetModel(model, realm, csrfToken, request, "", false, null);
			return "pages/reset_password";
		}
	}

	private static void applySensitiveHeaders(HttpServletResponse response) {
		response.setHeader("Referrer-Policy", "no-referrer");
		response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
	}

	private static Realm requirePasswordResetEnabled() {
		Realm realm = RealmContext.current();
		if (!realm.passwordResetEnabled()) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Password reset is disabled");
		}
		return realm;
	}

	private void populateForgotModel(
			Model model,
			Realm realm,
			CsrfToken csrfToken,
			HttpServletRequest request,
			boolean sent,
			String errorMessage
	) {
		RealmAttackProtection attackSettings = this.attackProtectionSettingsService.getOrDefaults(realm.id());
		boolean botRequired = this.attackProtectionPolicyService.isTurnstileRequired(
				realm.id(), TurnstileFlow.PASSWORD_RESET, ClientIpResolver.resolve(request), null);
		BotDetectionProvider botProvider = botRequired ? attackSettings.botProvider() : null;
		request.setAttribute(SecurityHeaderConstants.BOT_PROVIDER_ATTRIBUTE, botProvider);
		request.setAttribute(SecurityHeaderConstants.TURNSTILE_REQUIRED_ATTRIBUTE, botProvider == BotDetectionProvider.TURNSTILE);
		String altchaChallengeJson = (botProvider == BotDetectionProvider.ALTCHA)
				? this.altchaService.serializeChallengeJson(this.altchaService.generateChallenge(realm.id(), TurnstileFlow.PASSWORD_RESET, attackSettings))
				: null;

		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("sent", sent);
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("turnstileRequired", botRequired);
		model.addAttribute("turnstileSiteKey", botRequired ? attackSettings.turnstileSiteKey() : null);
		model.addAttribute("turnstileAction", TurnstileFlow.PASSWORD_RESET.actionName());
		model.addAttribute("botProvider", botProvider);
		model.addAttribute("altchaChallengeJson", altchaChallengeJson);
	}

	private void populateResetModel(
			Model model,
			Realm realm,
			CsrfToken csrfToken,
			HttpServletRequest request,
			String token,
			boolean tokenValid,
			String errorMessage
	) {
		RealmAttackProtection attackSettings = this.attackProtectionSettingsService.getOrDefaults(realm.id());
		boolean botRequired = tokenValid && this.attackProtectionPolicyService.isTurnstileRequired(
				realm.id(), TurnstileFlow.PASSWORD_RESET, ClientIpResolver.resolve(request), null);
		BotDetectionProvider botProvider = botRequired ? attackSettings.botProvider() : null;
		request.setAttribute(SecurityHeaderConstants.BOT_PROVIDER_ATTRIBUTE, botProvider);
		request.setAttribute(SecurityHeaderConstants.TURNSTILE_REQUIRED_ATTRIBUTE, botProvider == BotDetectionProvider.TURNSTILE);
		String altchaChallengeJson = (botProvider == BotDetectionProvider.ALTCHA)
				? this.altchaService.serializeChallengeJson(this.altchaService.generateChallenge(realm.id(), TurnstileFlow.PASSWORD_RESET, attackSettings))
				: null;

		model.addAttribute("realm", realm);
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("token", token);
		model.addAttribute("tokenValid", tokenValid);
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("turnstileRequired", botRequired);
		model.addAttribute("turnstileSiteKey", botRequired ? attackSettings.turnstileSiteKey() : null);
		model.addAttribute("turnstileAction", TurnstileFlow.PASSWORD_RESET.actionName());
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
