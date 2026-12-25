package com.yigitucun.warden.security.web;

import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.attackprotection.web.ClientIpResolver;
import com.yigitucun.warden.attackprotection.web.ClientKeyResolver;
import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.EffectiveClientConnections;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.forwardauth.web.ForwardAuthController;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.infrastructure.WardenCspHeaderWriter;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class LoginController {

	private final ClientConnectionService clientConnectionService;
	private final RealmForwardAuthService realmForwardAuthService;
	private final AttackProtectionSettingsService attackProtectionSettingsService;
	private final AttackProtectionPolicyService attackProtectionPolicyService;

	public LoginController(
			ClientConnectionService clientConnectionService,
			RealmForwardAuthService realmForwardAuthService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			AttackProtectionPolicyService attackProtectionPolicyService
	) {
		this.clientConnectionService = clientConnectionService;
		this.realmForwardAuthService = realmForwardAuthService;
		this.attackProtectionSettingsService = attackProtectionSettingsService;
		this.attackProtectionPolicyService = attackProtectionPolicyService;
	}

	@GetMapping("/realms/{realm}/login")
	public String login(
			@RequestParam(name = "error", required = false) String error,
			@RequestParam(name = "logout", required = false) String logout,
			@RequestParam(name = "registered", required = false) String registered,
			@RequestParam(name = "reset", required = false) String reset,
			@RequestParam(name = ForwardAuthController.REDIRECT_PARAM, required = false) String redirectUrl,
			CsrfToken csrfToken,
			HttpServletRequest request,
			Model model
	) {
		Realm realm = RealmContext.current();
		String validatedRedirect = this.realmForwardAuthService.validateReturnUrlForRealm(realm.id(), redirectUrl);
		String pendingClientId = ClientKeyResolver.resolvePendingOAuth2ClientId(request, realm.name());
		EffectiveClientConnections connections =
				this.clientConnectionService.resolveEffectivePolicy(realm, pendingClientId);
		boolean passwordEnabled = connections.passwordAllowed();
		boolean passkeysEnabled = connections.passkeyAllowed();
		boolean noConnectionsAvailable = !connections.hasAnyAllowedConnection();

		RealmAttackProtection attackSettings = this.attackProtectionSettingsService.getOrDefaults(realm.id());
		boolean turnstileRequired = passwordEnabled && this.attackProtectionPolicyService.isTurnstileRequired(
				realm.id(), TurnstileFlow.LOGIN, ClientIpResolver.resolve(request), null);
		request.setAttribute(WardenCspHeaderWriter.TURNSTILE_REQUIRED_ATTRIBUTE, turnstileRequired);

		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfHeaderName", csrfToken.getHeaderName());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("hasError", error != null);
		model.addAttribute("emailUnverifiedError", "email_unverified".equals(error));
		model.addAttribute("botCheckError", "bot_check".equals(error));
		model.addAttribute("connectionDisabledError", "connection_disabled".equals(error));
		model.addAttribute("loggedOut", logout != null);
		model.addAttribute("registered", registered != null);
		model.addAttribute("registeredVerifyRequired", "verify".equals(registered));
		model.addAttribute("passwordReset", reset != null);
		model.addAttribute("passwordEnabled", passwordEnabled);
		model.addAttribute("noConnectionsAvailable", noConnectionsAvailable);
		model.addAttribute("registrationEnabled", passwordEnabled && realm.registrationEnabled());
		model.addAttribute("passwordResetEnabled", passwordEnabled && realm.passwordResetEnabled());
		model.addAttribute("passkeysEnabled", passkeysEnabled);
		model.addAttribute("identityProviders", connections.allowedIdentityProviders());
		model.addAttribute("forwardAuthRedirect", validatedRedirect);
		model.addAttribute("turnstileRequired", turnstileRequired);
		model.addAttribute("turnstileSiteKey", turnstileRequired ? attackSettings.turnstileSiteKey() : null);
		model.addAttribute("turnstileAction", TurnstileFlow.LOGIN.actionName());
		if (!model.containsAttribute("breachedPasswordWarning")) {
			model.addAttribute("breachedPasswordWarning", null);
		}
		return "pages/login";
	}

}
