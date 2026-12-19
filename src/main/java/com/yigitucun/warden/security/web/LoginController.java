package com.yigitucun.warden.security.web;

import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class LoginController {

	private final IdentityProviderService identityProviderService;

	public LoginController(IdentityProviderService identityProviderService) {
		this.identityProviderService = identityProviderService;
	}

	@GetMapping("/realms/{realm}/login")
	public String login(
			@RequestParam(name = "error", required = false) String error,
			@RequestParam(name = "logout", required = false) String logout,
			@RequestParam(name = "registered", required = false) String registered,
			@RequestParam(name = "reset", required = false) String reset,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = RealmContext.current();
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("hasError", error != null);
		model.addAttribute("loggedOut", logout != null);
		model.addAttribute("registered", registered != null);
		model.addAttribute("registeredVerifyRequired", "verify".equals(registered));
		model.addAttribute("passwordReset", reset != null);
		model.addAttribute("registrationEnabled", realm.registrationEnabled());
		model.addAttribute("passwordResetEnabled", realm.passwordResetEnabled());
		model.addAttribute("identityProviders", this.identityProviderService.findEnabledByRealm(realm.id()));
		return "pages/login";
	}

}
