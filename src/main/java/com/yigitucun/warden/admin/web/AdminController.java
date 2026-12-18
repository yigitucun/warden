package com.yigitucun.warden.admin.web;

import java.util.List;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
@RequestMapping("/admin")
public class AdminController {

	private final AdminLayoutSupport layoutSupport;
	private final UserService userService;
	private final OAuth2ClientService oauth2ClientService;
	private final JwkKeyService jwkKeyService;

	public AdminController(
			AdminLayoutSupport layoutSupport,
			UserService userService,
			OAuth2ClientService oauth2ClientService,
			JwkKeyService jwkKeyService
	) {
		this.layoutSupport = layoutSupport;
		this.userService = userService;
		this.oauth2ClientService = oauth2ClientService;
		this.jwkKeyService = jwkKeyService;
	}

	@GetMapping("/")
	public String redirectTrailingSlash() {
		return "redirect:/admin";
	}

	@GetMapping
	public String overview(
			@RequestParam(name = "realm", required = false) String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("overview", realmName, authentication, csrfToken);
		List<Realm> realms = layout.realms();
		Realm activeRealm = layout.activeRealm();

		long enabledRealmsCount = realms.stream().filter(Realm::enabled).count();
		int activeRealmUsersCount = this.userService.findAllByRealm(activeRealm.id()).size();
		int activeRealmClientsCount = this.oauth2ClientService.findAllByRealm(activeRealm.id()).size();
		int activeRealmKeysCount = this.jwkKeyService.findAllByRealm(activeRealm.id()).size();

		model.addAttribute("layout", layout);
		model.addAttribute("totalRealmsCount", realms.size());
		model.addAttribute("enabledRealmsCount", enabledRealmsCount);
		model.addAttribute("activeRealmUsersCount", activeRealmUsersCount);
		model.addAttribute("activeRealmClientsCount", activeRealmClientsCount);
		model.addAttribute("activeRealmKeysCount", activeRealmKeysCount);
		return "pages/admin/overview";
	}

}
