package com.yigitucun.warden.invitation.web;

import java.util.ArrayList;
import java.util.List;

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
import com.yigitucun.warden.attackprotection.web.ClientIpResolver;
import com.yigitucun.warden.attackprotection.web.ClientKeyResolver;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.credential.application.PasswordPolicyViolationException;
import com.yigitucun.warden.email.application.EmailRecipient;
import com.yigitucun.warden.invitation.application.AcceptInvitationResult;
import com.yigitucun.warden.invitation.application.InvalidInvitationTokenException;
import com.yigitucun.warden.invitation.application.InvitationAcceptanceDetails;
import com.yigitucun.warden.invitation.application.UserInvitationConflictException;
import com.yigitucun.warden.invitation.application.UserInvitationService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.infrastructure.WardenCspHeaderWriter;
import com.yigitucun.warden.user.application.UserAlreadyExistsException;
import com.yigitucun.warden.web.WardenLocalizer;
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
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
public class InvitationAcceptController {

	private static final String REFERRER_POLICY_HEADER = "Referrer-Policy";
	private static final String NO_REFERRER = "no-referrer";
	private static final String NO_STORE = "no-store";

	private final UserInvitationService invitationService;
	private final AttackProtectionSettingsService attackProtectionSettingsService;
	private final AttackProtectionPolicyService attackProtectionPolicyService;
	private final TurnstileService turnstileService;
	private final AltchaService altchaService;
	private final BreachedPasswordService breachedPasswordService;
	private final SecurityEventRecorder securityEventRecorder;
	private final OAuth2ClientService oauth2ClientService;
	private final WardenLocalizer localizer;

	public InvitationAcceptController(
			UserInvitationService invitationService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			TurnstileService turnstileService,
			AltchaService altchaService,
			BreachedPasswordService breachedPasswordService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			WardenLocalizer localizer
	) {
		this.invitationService = invitationService;
		this.attackProtectionSettingsService = attackProtectionSettingsService;
		this.attackProtectionPolicyService = attackProtectionPolicyService;
		this.turnstileService = turnstileService;
		this.altchaService = altchaService;
		this.breachedPasswordService = breachedPasswordService;
		this.securityEventRecorder = securityEventRecorder;
		this.oauth2ClientService = oauth2ClientService;
		this.localizer = localizer;
	}

	/**
	 * Read-only GET handler so email link scanners and prefetchers never consume an invitation token.
	 */
	@GetMapping("/realms/{realm}/invitations/accept")
	public String acceptForm(
			@RequestParam(name = "token", defaultValue = "") String token,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		applySensitiveHeaders(response);
		Realm realm = RealmContext.current();
		try {
			InvitationAcceptanceDetails details = this.invitationService.inspectInvitation(realm, token);
			populateValidModel(
					model,
					realm,
					csrfToken,
					request,
					token.trim(),
					details.invitation().email(),
					details.suggestedUsername(),
					"",
					"",
					details.clientName(),
					null
			);
		}
		catch (UserInvitationConflictException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			populateErrorModel(
					model,
					realm,
					this.localizer.text("invitation.accept.error.emailTakenTitle"),
					this.localizer.text("invitation.accept.error.emailTakenDescription")
			);
		}
		catch (InvalidInvitationTokenException ex) {
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			populateErrorModel(
					model,
					realm,
					this.localizer.text("invitation.accept.error.invalidTitle"),
					this.localizer.text("invitation.accept.error.invalidDescription")
			);
		}
		return "pages/invitation_accept";
	}

	@PostMapping("/realms/{realm}/invitations/accept")
	public String accept(
			@RequestParam(name = "token", defaultValue = "") String token,
			@RequestParam(name = "username", defaultValue = "") String username,
			@RequestParam(name = "firstName", defaultValue = "") String firstName,
			@RequestParam(name = "lastName", defaultValue = "") String lastName,
			@RequestParam(name = "password", defaultValue = "") String password,
			@RequestParam(name = "confirmPassword", defaultValue = "") String confirmPassword,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		applySensitiveHeaders(response);
		Realm realm = RealmContext.current();
		String trimmedToken = token.trim();
		String trimmedUsername = username.trim();
		String trimmedFirstName = firstName.trim();
		String trimmedLastName = lastName.trim();

		InvitationAcceptanceDetails details;
		try {
			details = this.invitationService.inspectInvitation(realm, trimmedToken);
		}
		catch (UserInvitationConflictException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			populateErrorModel(
					model,
					realm,
					this.localizer.text("invitation.accept.error.emailTakenTitle"),
					this.localizer.text("invitation.accept.error.emailTakenDescription")
			);
			return "pages/invitation_accept";
		}
		catch (InvalidInvitationTokenException ex) {
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			populateErrorModel(
					model,
					realm,
					this.localizer.text("invitation.accept.error.invalidTitle"),
					this.localizer.text("invitation.accept.error.invalidDescription")
			);
			return "pages/invitation_accept";
		}

		String invitedEmail = details.invitation().email();
		String clientName = details.clientName();
		String clientKey = details.invitation().clientId() != null
				? details.invitation().clientId()
				: ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService);

		String botToken = this.turnstileService.extractToken(request, realm.id());
		TurnstileService.TurnstileVerificationResult botCheck = this.turnstileService.verifyIfRequired(
				realm.id(), TurnstileFlow.SIGNUP, botToken, ClientIpResolver.resolve(request), trimmedUsername, clientKey);
		if (!botCheck.allowed()) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "invitation");
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateValidModel(model, realm, csrfToken, request, trimmedToken, invitedEmail,
					trimmedUsername, trimmedFirstName, trimmedLastName, clientName,
					this.localizer.text("attackProtection.botCheck.failed"));
			return "pages/invitation_accept";
		}

		String preValidationError = validatePasswordInput(realm, password, confirmPassword);
		if (preValidationError != null) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "invitation");
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateValidModel(model, realm, csrfToken, request, trimmedToken, invitedEmail,
					trimmedUsername, trimmedFirstName, trimmedLastName, clientName, preValidationError);
			return "pages/invitation_accept";
		}

		EmailRecipient recipient = new EmailRecipient(invitedEmail, trimmedUsername, trimmedFirstName, trimmedLastName);
		BreachedPasswordEvaluation hibpResult = this.breachedPasswordService.evaluate(
				realm.id(), password, HibpFlow.SIGNUP, clientKey, recipient);
		if (hibpResult == BreachedPasswordEvaluation.BLOCKED) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "invitation");
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateValidModel(model, realm, csrfToken, request, trimmedToken, invitedEmail,
					trimmedUsername, trimmedFirstName, trimmedLastName, clientName,
					this.localizer.text("attackProtection.hibp.blocked"));
			return "pages/invitation_accept";
		}
		if (hibpResult == BreachedPasswordEvaluation.UNAVAILABLE_FAIL_CLOSED) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "invitation");
			response.setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
			populateValidModel(model, realm, csrfToken, request, trimmedToken, invitedEmail,
					trimmedUsername, trimmedFirstName, trimmedLastName, clientName,
					this.localizer.text("attackProtection.hibp.unavailable"));
			return "pages/invitation_accept";
		}

		try {
			AcceptInvitationResult result = this.invitationService.acceptInvitation(
					realm,
					trimmedToken,
					trimmedUsername,
					trimmedFirstName,
					trimmedLastName,
					password,
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_SUCCESS, clientKey, "invitation");
			if (hibpResult == BreachedPasswordEvaluation.WARN) {
				redirectAttributes.addFlashAttribute(
						"breachedPasswordWarning",
						this.localizer.text("attackProtection.hibp.warning")
				);
			}
			return "redirect:" + result.redirectUrl();
		}
		catch (UserInvitationConflictException ex) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "invitation");
			response.setStatus(HttpStatus.CONFLICT.value());
			populateErrorModel(
					model,
					realm,
					this.localizer.text("invitation.accept.error.emailTakenTitle"),
					this.localizer.text("invitation.accept.error.emailTakenDescription")
			);
			return "pages/invitation_accept";
		}
		catch (InvalidInvitationTokenException ex) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "invitation");
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			populateErrorModel(
					model,
					realm,
					this.localizer.text("invitation.accept.error.invalidTitle"),
					this.localizer.text("invitation.accept.error.invalidDescription")
			);
			return "pages/invitation_accept";
		}
		catch (UserAlreadyExistsException ex) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "invitation");
			response.setStatus(HttpStatus.CONFLICT.value());
			populateValidModel(model, realm, csrfToken, request, trimmedToken, invitedEmail,
					trimmedUsername, trimmedFirstName, trimmedLastName, clientName,
					this.localizer.text("invitation.accept.error.usernameTaken"));
			return "pages/invitation_accept";
		}
		catch (PasswordPolicyViolationException ex) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "invitation");
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateValidModel(model, realm, csrfToken, request, trimmedToken, invitedEmail,
					trimmedUsername, trimmedFirstName, trimmedLastName, clientName,
					resolvePasswordPolicyError(ex));
			return "pages/invitation_accept";
		}
		catch (IllegalArgumentException ex) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "invitation");
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = trimmedUsername.isEmpty()
					? this.localizer.text("admin.users.error.usernameRequired")
					: this.localizer.text("admin.users.error.usernameInvalid");
			populateValidModel(model, realm, csrfToken, request, trimmedToken, invitedEmail,
					trimmedUsername, trimmedFirstName, trimmedLastName, clientName, errorMessage);
			return "pages/invitation_accept";
		}
	}

	private static void applySensitiveHeaders(HttpServletResponse response) {
		response.setHeader(REFERRER_POLICY_HEADER, NO_REFERRER);
		response.setHeader(HttpHeaders.CACHE_CONTROL, NO_STORE);
	}

	private void populateValidModel(
			Model model,
			Realm realm,
			CsrfToken csrfToken,
			HttpServletRequest request,
			String token,
			String email,
			String username,
			String firstName,
			String lastName,
			String clientName,
			String errorMessage
	) {
		RealmAttackProtection attackSettings = this.attackProtectionSettingsService.getOrDefaults(realm.id());
		boolean botRequired = this.attackProtectionPolicyService.isTurnstileRequired(
				realm.id(), TurnstileFlow.SIGNUP, ClientIpResolver.resolve(request), username);
		BotDetectionProvider botProvider = botRequired ? attackSettings.botProvider() : null;
		request.setAttribute(WardenCspHeaderWriter.BOT_PROVIDER_ATTRIBUTE, botProvider);
		request.setAttribute(WardenCspHeaderWriter.TURNSTILE_REQUIRED_ATTRIBUTE, botProvider == BotDetectionProvider.TURNSTILE);
		String altchaChallengeJson = (botProvider == BotDetectionProvider.ALTCHA)
				? this.altchaService.serializeChallengeJson(
						this.altchaService.generateChallenge(realm.id(), TurnstileFlow.SIGNUP, attackSettings))
				: null;

		model.addAttribute("valid", true);
		model.addAttribute("realm", realm);
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("token", token);
		model.addAttribute("email", email);
		model.addAttribute("username", username);
		model.addAttribute("firstName", firstName);
		model.addAttribute("lastName", lastName);
		model.addAttribute("clientName", clientName);
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("errorTitle", null);
		model.addAttribute("turnstileRequired", botRequired);
		model.addAttribute("turnstileSiteKey", botRequired ? attackSettings.turnstileSiteKey() : null);
		model.addAttribute("turnstileAction", TurnstileFlow.SIGNUP.actionName());
		model.addAttribute("botProvider", botProvider);
		model.addAttribute("altchaChallengeJson", altchaChallengeJson);
	}

	private void populateErrorModel(Model model, Realm realm, String errorTitle, String errorMessage) {
		model.addAttribute("valid", false);
		model.addAttribute("realm", realm);
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfParameterName", "");
		model.addAttribute("csrfToken", "");
		model.addAttribute("token", "");
		model.addAttribute("email", "");
		model.addAttribute("username", "");
		model.addAttribute("firstName", "");
		model.addAttribute("lastName", "");
		model.addAttribute("clientName", null);
		model.addAttribute("errorTitle", errorTitle);
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("turnstileRequired", false);
		model.addAttribute("turnstileSiteKey", null);
		model.addAttribute("turnstileAction", TurnstileFlow.SIGNUP.actionName());
		model.addAttribute("botProvider", null);
		model.addAttribute("altchaChallengeJson", null);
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
