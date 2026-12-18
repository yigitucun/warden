package com.yigitucun.warden.admin.web;

import java.util.List;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.user.application.UserService;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

@Controller
@RequestMapping("/admin")
public class AdminController {

	private final RealmService realmService;
	private final UserService userService;
	private final OAuth2ClientService oauth2ClientService;
	private final JwkKeyService jwkKeyService;

	public AdminController(
			RealmService realmService,
			UserService userService,
			OAuth2ClientService oauth2ClientService,
			JwkKeyService jwkKeyService
	) {
		this.realmService = realmService;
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
		List<Realm> realms = this.realmService.findAll();
		Realm userRealm = resolveUserRealm(authentication, realms);
		Realm activeRealm = resolveActiveRealm(realmName, userRealm, realms);

		long enabledRealmsCount = realms.stream().filter(Realm::enabled).count();
		int activeRealmUsersCount = this.userService.findAllByRealm(activeRealm.id()).size();
		int activeRealmClientsCount = this.oauth2ClientService.findAllByRealm(activeRealm.id()).size();
		int activeRealmKeysCount = this.jwkKeyService.findAllByRealm(activeRealm.id()).size();

		AdminLayoutModel layout = new AdminLayoutModel(
				"overview",
				activeRealm,
				realms,
				authentication.getName(),
				userRealm.name(),
				csrfToken.getParameterName(),
				csrfToken.getToken()
		);

		model.addAttribute("layout", layout);
		model.addAttribute("totalRealmsCount", realms.size());
		model.addAttribute("enabledRealmsCount", enabledRealmsCount);
		model.addAttribute("activeRealmUsersCount", activeRealmUsersCount);
		model.addAttribute("activeRealmClientsCount", activeRealmClientsCount);
		model.addAttribute("activeRealmKeysCount", activeRealmKeysCount);
		return "pages/admin/overview";
	}

	private Realm resolveUserRealm(Authentication authentication, List<Realm> realms) {
		if (authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
			return realms.stream()
					.filter(realm -> realm.id().equals(userDetails.getRealmId()))
					.findFirst()
					.orElseGet(() -> defaultRealm(realms));
		}
		return defaultRealm(realms);
	}

	private Realm resolveActiveRealm(String requestedRealmName, Realm fallbackRealm, List<Realm> realms) {
		if (requestedRealmName == null || requestedRealmName.isBlank()) {
			return fallbackRealm;
		}
		String trimmed = requestedRealmName.trim();
		return realms.stream()
				.filter(realm -> realm.name().equals(trimmed))
				.findFirst()
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + trimmed));
	}

	private Realm defaultRealm(List<Realm> realms) {
		return realms.stream()
				.filter(Realm::isMaster)
				.findFirst()
				.orElseGet(() -> realms.stream()
						.findFirst()
						.orElseThrow(() -> new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "No realms configured")));
	}

}
