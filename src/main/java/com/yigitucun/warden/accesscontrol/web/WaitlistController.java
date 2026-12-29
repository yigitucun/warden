package com.yigitucun.warden.accesscontrol.web;

import com.yigitucun.warden.accesscontrol.application.SignupBlockedException;
import com.yigitucun.warden.accesscontrol.application.WaitlistService;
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
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.AccessMode;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.infrastructure.WardenCspHeaderWriter;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

@Controller
public class WaitlistController {

	private final WaitlistService waitlistService;
	private final AttackProtectionSettingsService attackProtectionSettingsService;
	private final AttackProtectionPolicyService attackProtectionPolicyService;
	private final TurnstileService turnstileService;
	private final AltchaService altchaService;
	private final SecurityEventRecorder securityEventRecorder;
	private final OAuth2ClientService oauth2ClientService;
	private final WardenLocalizer localizer;

	public WaitlistController(
			WaitlistService waitlistService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			TurnstileService turnstileService,
			AltchaService altchaService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			WardenLocalizer localizer
	) {
		this.waitlistService = waitlistService;
		this.attackProtectionSettingsService = attackProtectionSettingsService;
		this.attackProtectionPolicyService = attackProtectionPolicyService;
		this.turnstileService = turnstileService;
		this.altchaService = altchaService;
		this.securityEventRecorder = securityEventRecorder;
		this.oauth2ClientService = oauth2ClientService;
		this.localizer = localizer;
	}

	@GetMapping("/realms/{realm}/waitlist")
	public String waitlistForm(
			@RequestParam(name = "submitted", required = false) String submitted,
			CsrfToken csrfToken,
			HttpServletRequest request,
			Model model
	) {
		Realm realm = requireWaitlistEnabled();
		populateModel(model, realm, csrfToken, request, "", "", "", submitted != null, null);
		return "pages/waitlist";
	}

	@PostMapping("/realms/{realm}/waitlist")
	public String submit(
			@RequestParam(name = "email", defaultValue = "") String email,
			@RequestParam(name = "displayName", defaultValue = "") String displayName,
			@RequestParam(name = "note", defaultValue = "") String note,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		Realm realm = requireWaitlistEnabled();
		String trimmedEmail = email.trim();
		String trimmedDisplayName = displayName.trim();
		String trimmedNote = note.trim();
		String clientKey = ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService);

		String botToken = this.turnstileService.extractToken(request, realm.id());
		TurnstileService.TurnstileVerificationResult botCheck = this.turnstileService.verifyIfRequired(
				realm.id(), TurnstileFlow.SIGNUP, botToken, ClientIpResolver.resolve(request), trimmedEmail, clientKey);
		if (!botCheck.allowed()) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "waitlist");
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateModel(model, realm, csrfToken, request, trimmedEmail, trimmedDisplayName, trimmedNote,
					false, this.localizer.text("attackProtection.botCheck.failed"));
			return "pages/waitlist";
		}

		try {
			this.waitlistService.submit(
					realm,
					trimmedEmail,
					trimmedDisplayName,
					trimmedNote,
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			return "redirect:/realms/" + realm.name() + "/waitlist?submitted";
		}
		catch (SignupBlockedException ex) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.SIGNUP_FAILURE, clientKey, "waitlist");
			response.setStatus(HttpStatus.FORBIDDEN.value());
			populateModel(model, realm, csrfToken, request, trimmedEmail, trimmedDisplayName, trimmedNote,
					false, this.localizer.text("register.error.blockedIdentifier"));
			return "pages/waitlist";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateModel(model, realm, csrfToken, request, trimmedEmail, trimmedDisplayName, trimmedNote,
					false, this.localizer.text("admin.users.error.emailInvalid"));
			return "pages/waitlist";
		}
	}

	private static Realm requireWaitlistEnabled() {
		Realm realm = RealmContext.current();
		if (realm.accessMode() != AccessMode.WAITLIST) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Waitlist is not enabled");
		}
		return realm;
	}

	private void populateModel(
			Model model,
			Realm realm,
			CsrfToken csrfToken,
			HttpServletRequest request,
			String email,
			String displayName,
			String note,
			boolean submitted,
			String errorMessage
	) {
		RealmAttackProtection attackSettings = this.attackProtectionSettingsService.getOrDefaults(realm.id());
		boolean botRequired = this.attackProtectionPolicyService.isTurnstileRequired(
				realm.id(), TurnstileFlow.SIGNUP, ClientIpResolver.resolve(request), null);
		BotDetectionProvider botProvider = botRequired ? attackSettings.botProvider() : null;
		request.setAttribute(WardenCspHeaderWriter.BOT_PROVIDER_ATTRIBUTE, botProvider);
		request.setAttribute(WardenCspHeaderWriter.TURNSTILE_REQUIRED_ATTRIBUTE, botProvider == BotDetectionProvider.TURNSTILE);
		String altchaChallengeJson = (botProvider == BotDetectionProvider.ALTCHA)
				? this.altchaService.serializeChallengeJson(
						this.altchaService.generateChallenge(realm.id(), TurnstileFlow.SIGNUP, attackSettings))
				: null;

		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("email", email);
		model.addAttribute("displayName", displayName);
		model.addAttribute("note", note);
		model.addAttribute("submitted", submitted);
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("turnstileRequired", botRequired);
		model.addAttribute("turnstileSiteKey", botRequired ? attackSettings.turnstileSiteKey() : null);
		model.addAttribute("turnstileAction", TurnstileFlow.SIGNUP.actionName());
		model.addAttribute("botProvider", botProvider);
		model.addAttribute("altchaChallengeJson", altchaChallengeJson);
	}

}
