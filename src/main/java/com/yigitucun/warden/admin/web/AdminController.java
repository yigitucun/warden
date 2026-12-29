package com.yigitucun.warden.admin.web;

import com.yigitucun.warden.audit.application.ActivityRange;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.application.DailyActivityPoint;
import com.yigitucun.warden.audit.application.RealmActivityReport;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.web.WardenLocalizer;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

@Controller
@RequestMapping("/admin")
public class AdminController {

	private final AdminLayoutSupport layoutSupport;
	private final UserService userService;
	private final OAuth2ClientService oauth2ClientService;
	private final UserSessionService userSessionService;
	private final IdentityProviderService identityProviderService;
	private final AuditLogService auditLogService;
	private final WardenLocalizer localizer;
	private final JsonMapper jsonMapper = JsonMapper.builder().build();

	public AdminController(
			AdminLayoutSupport layoutSupport,
			UserService userService,
			OAuth2ClientService oauth2ClientService,
			UserSessionService userSessionService,
			IdentityProviderService identityProviderService,
			AuditLogService auditLogService,
			WardenLocalizer localizer
	) {
		this.layoutSupport = layoutSupport;
		this.userService = userService;
		this.oauth2ClientService = oauth2ClientService;
		this.userSessionService = userSessionService;
		this.identityProviderService = identityProviderService;
		this.auditLogService = auditLogService;
		this.localizer = localizer;
	}

	@GetMapping("/")
	public String redirectTrailingSlash() {
		return "redirect:/admin";
	}

	@GetMapping
	public String overview(
			@RequestParam(name = "realm", required = false) String realmName,
			@RequestParam(name = "range", required = false) String rangeParam,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		if ((realmName == null || realmName.isBlank()) && !this.layoutSupport.isSuperAdmin(authentication)) {
			String assignedSlug = this.layoutSupport.findFirstAssignedRealmSlug(authentication)
					.orElseThrow(() -> new org.springframework.web.server.ResponseStatusException(
							org.springframework.http.HttpStatus.FORBIDDEN, "No accessible realms assigned"));
			return "redirect:/admin/realms/" + assignedSlug;
		}
		AdminLayoutModel layout = this.layoutSupport.createLayout("overview", realmName, authentication, csrfToken);
		Realm activeRealm = layout.activeRealm();
		ActivityRange range = ActivityRange.parse(rangeParam);

		long totalUsersCount = this.userService.countByRealm(activeRealm.id());
		long totalClientsCount = this.oauth2ClientService.countByRealm(activeRealm.id());
		long activeSessionsCount = this.userSessionService.countActiveByRealm(activeRealm.id());
		long identityProvidersCount = this.identityProviderService.countByRealm(activeRealm.id());

		RealmActivityReport activity = this.auditLogService.getRealmActivity(activeRealm.id(), range);
		String activityChartJson = buildActivityChartJson(activity);

		model.addAttribute("layout", layout);
		model.addAttribute("totalUsersCount", totalUsersCount);
		model.addAttribute("totalClientsCount", totalClientsCount);
		model.addAttribute("activeSessionsCount", activeSessionsCount);
		model.addAttribute("identityProvidersCount", identityProvidersCount);
		model.addAttribute("activity", activity);
		model.addAttribute("activityChartJson", activityChartJson);
		return "pages/admin/overview";
	}

	private String buildActivityChartJson(RealmActivityReport report) {
		ObjectNode root = this.jsonMapper.createObjectNode();
		root.put("range", report.range().paramValue());

		ObjectNode seriesNode = root.putObject("series");
		ArrayNode dauPoints = seriesNode.putObject("dau")
				.put("label", this.localizer.text("admin.activity.chart.dau"))
				.putArray("points");
		ArrayNode successfulLoginPoints = seriesNode.putObject("successfulLogins")
				.put("label", this.localizer.text("admin.activity.chart.successfulLogins"))
				.putArray("points");
		ArrayNode signupPoints = seriesNode.putObject("signups")
				.put("label", this.localizer.text("admin.activity.chart.signups"))
				.putArray("points");
		ArrayNode failedLoginPoints = seriesNode.putObject("failedLogins")
				.put("label", this.localizer.text("admin.activity.chart.failedLogins"))
				.putArray("points");

		for (DailyActivityPoint point : report.dailyPoints()) {
			String monthShort = this.localizer.text("common.month.short." + point.date().getMonthValue());
			String label = "tr".equalsIgnoreCase(this.localizer.languageCode())
					? point.date().getDayOfMonth() + " " + monthShort
					: monthShort + " " + point.date().getDayOfMonth();
			String isoDate = point.date().toString();
			dauPoints.addObject().put("date", isoDate).put("label", label).put("value", point.dailyActiveUsers());
			successfulLoginPoints.addObject().put("date", isoDate).put("label", label).put("value", point.successfulLogins());
			signupPoints.addObject().put("date", isoDate).put("label", label).put("value", point.signups());
			failedLoginPoints.addObject().put("date", isoDate).put("label", label).put("value", point.failedLogins());
		}

		return this.jsonMapper.writeValueAsString(root).replace("</", "<\\/");
	}

}
