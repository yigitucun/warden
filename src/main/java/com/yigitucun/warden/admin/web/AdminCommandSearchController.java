package com.yigitucun.warden.admin.web;

import java.util.List;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.application.OrganizationSummary;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

@Controller
@RequestMapping("/admin/command")
public class AdminCommandSearchController {

	static final int MAX_RESULTS_PER_GROUP = 5;
	static final int MAX_QUERY_LENGTH = 100;

	private final RealmService realmService;
	private final UserService userService;
	private final OAuth2ClientService oauth2ClientService;
	private final OrganizationService organizationService;
	private final AdminLayoutSupport layoutSupport;

	public AdminCommandSearchController(
			RealmService realmService,
			UserService userService,
			OAuth2ClientService oauth2ClientService,
			OrganizationService organizationService,
			AdminLayoutSupport layoutSupport
	) {
		this.realmService = realmService;
		this.userService = userService;
		this.oauth2ClientService = oauth2ClientService;
		this.organizationService = organizationService;
		this.layoutSupport = layoutSupport;
	}

	@GetMapping("/search")
	public String search(
			@RequestParam(name = "realm", required = false) String realmName,
			@RequestParam(name = "q", defaultValue = "") String query,
			Authentication authentication,
			Model model
	) {
		String resolvedRealmName = (realmName != null && !realmName.isBlank())
				? realmName.trim()
				: this.layoutSupport.resolveActiveRealmName(authentication);
		Realm activeRealm = this.realmService.findByName(resolvedRealmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + resolvedRealmName));

		String trimmed = query == null ? "" : query.trim();
		if (trimmed.length() > MAX_QUERY_LENGTH) {
			trimmed = trimmed.substring(0, MAX_QUERY_LENGTH);
		}

		List<User> users = List.of();
		List<OAuth2Client> clients = List.of();
		List<OrganizationSummary> organizations = List.of();

		if (!trimmed.isEmpty()) {
			users = this.userService.findPageByRealm(activeRealm.id(), trimmed, 0, MAX_RESULTS_PER_GROUP).items();
			clients = this.oauth2ClientService.findPageByRealm(activeRealm.id(), trimmed, 0, MAX_RESULTS_PER_GROUP).items();
			organizations = this.organizationService.findSummariesPage(activeRealm.id(), trimmed, 0, MAX_RESULTS_PER_GROUP).items();
		}

		model.addAttribute("realmName", activeRealm.name());
		model.addAttribute("query", trimmed);
		model.addAttribute("users", users);
		model.addAttribute("clients", clients);
		model.addAttribute("organizations", organizations);
		return "pages/admin/command/searchResults";
	}

}
