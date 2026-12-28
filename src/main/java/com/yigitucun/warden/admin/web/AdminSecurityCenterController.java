package com.yigitucun.warden.admin.web;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.application.SecurityActor;
import com.yigitucun.warden.attackprotection.application.SecurityAlertPage;
import com.yigitucun.warden.attackprotection.application.SecurityAlertService;
import com.yigitucun.warden.attackprotection.application.SecurityCenterService;
import com.yigitucun.warden.attackprotection.application.SecurityCenterService.SecurityBadgeCounts;
import com.yigitucun.warden.attackprotection.application.SecurityCenterService.SecurityCenterOverviewReport;
import com.yigitucun.warden.attackprotection.application.SecurityCenterService.SecurityCenterThreatMonitoringReport;
import com.yigitucun.warden.attackprotection.application.SecurityIpBlockPage;
import com.yigitucun.warden.attackprotection.application.SecurityIpBlockService;
import com.yigitucun.warden.attackprotection.domain.IpAllowListMatcher;
import com.yigitucun.warden.attackprotection.domain.IpBlockSource;
import com.yigitucun.warden.attackprotection.domain.SecurityAlertSeverity;
import com.yigitucun.warden.attackprotection.domain.SecurityAlertStatus;
import com.yigitucun.warden.attackprotection.domain.SecurityIpBlock;
import com.yigitucun.warden.attackprotection.domain.SecurityTimeRange;
import com.yigitucun.warden.admin.web.SecurityChartModel.SecurityChartSeries;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
public class AdminSecurityCenterController {

	private static final String ACTIVE_NAV = "security-center";
	private static final String CRUMB_SECURITY = "admin.attackProtection.breadcrumb.security";
	private static final String CRUMB_SECURITY_CENTER = "admin.nav.securityCenter";

	private final RealmService realmService;
	private final SecurityCenterService securityCenterService;
	private final SecurityIpBlockService ipBlockService;
	private final SecurityAlertService alertService;
	private final AttackProtectionSettingsService settingsService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminSecurityCenterController(
			RealmService realmService,
			SecurityCenterService securityCenterService,
			SecurityIpBlockService ipBlockService,
			SecurityAlertService alertService,
			AttackProtectionSettingsService settingsService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.securityCenterService = securityCenterService;
		this.ipBlockService = ipBlockService;
		this.alertService = alertService;
		this.settingsService = settingsService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	@GetMapping("/admin/security-center")
	public String redirectOverviewToActiveRealm(Authentication authentication) {
		String activeRealm = this.layoutSupport.resolveActiveRealmName(authentication);
		return "redirect:/admin/realms/" + activeRealm + "/security-center";
	}

	@GetMapping("/admin/security-center/{tab:overview|threat-monitoring|blocked-ips|alert-history}")
	public String redirectTabToActiveRealm(
			@PathVariable("tab") String tab,
			Authentication authentication
	) {
		String activeRealm = this.layoutSupport.resolveActiveRealmName(authentication);
		if ("overview".equals(tab)) {
			return "redirect:/admin/realms/" + activeRealm + "/security-center";
		}
		return "redirect:/admin/realms/" + activeRealm + "/security-center/" + tab;
	}

	@GetMapping("/admin/realms/{realm}/security-center")
	public String overview(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "tab", required = false) String tab,
			@RequestParam(name = "range", defaultValue = "7d") String rangeParam,
			@RequestParam(name = "clientKey", required = false) List<String> clientKeys,
			@RequestParam(name = "connectionKey", required = false) List<String> connectionKeys,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		if (tab != null && !tab.isBlank() && !"overview".equalsIgnoreCase(tab.trim())) {
			String normalizedTab = tab.trim().toLowerCase(Locale.ROOT);
			if (List.of("threat-monitoring", "blocked-ips", "alert-history").contains(normalizedTab)) {
				return "redirect:/admin/realms/" + realmName + "/security-center/" + normalizedTab;
			}
		}

		Realm realm = getRealmOrNotFound(realmName);
		SecurityTimeRange range = SecurityTimeRange.fromParam(rangeParam);
		SecurityCenterOverviewReport report = this.securityCenterService.getOverview(
				realm.id(), range, clientKeys, connectionKeys);

		SecurityChartModel threatsChart = SecurityChartModel.create(
				this.localizer.text("admin.securityCenter.overview.threatTrends"),
				this.localizer.text("admin.securityCenter.chart.threatsSummary", report.totalThreats()),
				AdminLayoutModel.localizeChartLabels(report.axisLabels(), this.localizer),
				AdminLayoutModel.localizeChartLabels(report.tooltipLabels(), this.localizer),
				List.of(
						new SecurityChartSeries(this.localizer.text("admin.securityCenter.threat.ipThrottle"),
								"var(--warden-chart-1)", "warden-sc-dot-1", report.ipThrottleSeries()),
						new SecurityChartSeries(this.localizer.text("admin.securityCenter.threat.bruteForce"),
								"var(--warden-chart-2)", "warden-sc-dot-2", report.bruteForceSeries()),
						new SecurityChartSeries(this.localizer.text("admin.securityCenter.threat.botCheck"),
								"var(--warden-chart-3)", "warden-sc-dot-3", report.botCheckSeries()),
						new SecurityChartSeries(this.localizer.text("admin.securityCenter.threat.mfaFailure"),
								"var(--warden-chart-4)", "warden-sc-dot-4", report.mfaFailureSeries()),
						new SecurityChartSeries(this.localizer.text("admin.securityCenter.threat.breachedPasswords"),
								"var(--warden-chart-5)", "warden-sc-dot-5", report.breachedPasswordSeries())
				),
				true,
				false
		);

		SecurityChartModel loginChart = SecurityChartModel.create(
				this.localizer.text("admin.securityCenter.overview.loginAttempts"),
				this.localizer.text("admin.securityCenter.overview.succeededFailed",
						report.loginSuccessTotal(), report.loginFailureTotal()),
				AdminLayoutModel.localizeChartLabels(report.axisLabels(), this.localizer),
				AdminLayoutModel.localizeChartLabels(report.tooltipLabels(), this.localizer),
				List.of(
						new SecurityChartSeries(this.localizer.text("admin.securityCenter.series.succeeded"),
								"var(--warden-chart-success)", "warden-sc-dot-success", report.loginSuccessSeries()),
						new SecurityChartSeries(this.localizer.text("admin.securityCenter.series.failed"),
								"var(--warden-chart-danger)", "warden-sc-dot-danger", report.loginFailureSeries())
				),
				true,
				true
		);

		SecurityChartModel signupChart = SecurityChartModel.create(
				this.localizer.text("admin.securityCenter.overview.signupAttempts"),
				this.localizer.text("admin.securityCenter.overview.succeededFailed",
						report.signupSuccessTotal(), report.signupFailureTotal()),
				AdminLayoutModel.localizeChartLabels(report.axisLabels(), this.localizer),
				AdminLayoutModel.localizeChartLabels(report.tooltipLabels(), this.localizer),
				List.of(
						new SecurityChartSeries(this.localizer.text("admin.securityCenter.series.succeeded"),
								"var(--warden-chart-success)", "warden-sc-dot-success", report.signupSuccessSeries()),
						new SecurityChartSeries(this.localizer.text("admin.securityCenter.series.failed"),
								"var(--warden-chart-danger)", "warden-sc-dot-danger", report.signupFailureSeries())
				),
				true,
				true
		);

		String baseUrl = "/admin/realms/" + realm.name() + "/security-center";
		model.addAttribute("layout", createLayout(realm, authentication, csrfToken));
		model.addAttribute("realm", realm);
		model.addAttribute("report", report);
		model.addAttribute("retentionDays", this.securityCenterService.getMetricRetentionDays());
		model.addAttribute("refreshHref", buildFilterUrl(baseUrl, report.range(), report.selectedClientKeys(), report.selectedConnectionKeys()));
		model.addAttribute("threatsChart", threatsChart);
		model.addAttribute("loginChart", loginChart);
		model.addAttribute("signupChart", signupChart);
		return "pages/admin/securitycenter/overview";
	}

	@GetMapping("/admin/realms/{realm}/security-center/threat-monitoring")
	public String threatMonitoring(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "range", defaultValue = "7d") String rangeParam,
			@RequestParam(name = "clientKey", required = false) List<String> clientKeys,
			@RequestParam(name = "connectionKey", required = false) List<String> connectionKeys,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		SecurityTimeRange range = SecurityTimeRange.fromParam(rangeParam);
		SecurityCenterThreatMonitoringReport report = this.securityCenterService.getThreatMonitoring(
				realm.id(), range, clientKeys, connectionKeys);

		SecurityChartModel botChart = SecurityChartModel.create(
				this.localizer.text("admin.securityCenter.monitor.bots.title"),
				this.localizer.text("admin.securityCenter.chart.singleSummary",
						this.localizer.text("admin.securityCenter.threat.botCheck"), report.botCheckTotal()),
				AdminLayoutModel.localizeChartLabels(report.axisLabels(), this.localizer),
				AdminLayoutModel.localizeChartLabels(report.tooltipLabels(), this.localizer),
				List.of(new SecurityChartSeries(this.localizer.text("admin.securityCenter.threat.botCheck"),
						"var(--warden-chart-3)", "warden-sc-dot-3", report.botCheckSeries())),
				false,
				true
		);

		SecurityChartModel ipThrottleChart = SecurityChartModel.create(
				this.localizer.text("admin.securityCenter.monitor.ipThrottle.title"),
				this.localizer.text("admin.securityCenter.chart.singleSummary",
						this.localizer.text("admin.securityCenter.threat.ipThrottle"), report.ipThrottleTotal()),
				AdminLayoutModel.localizeChartLabels(report.axisLabels(), this.localizer),
				AdminLayoutModel.localizeChartLabels(report.tooltipLabels(), this.localizer),
				List.of(new SecurityChartSeries(this.localizer.text("admin.securityCenter.threat.ipThrottle"),
						"var(--warden-chart-1)", "warden-sc-dot-1", report.ipThrottleSeries())),
				false,
				true
		);

		SecurityChartModel bruteForceChart = SecurityChartModel.create(
				this.localizer.text("admin.securityCenter.monitor.bruteForce.title"),
				this.localizer.text("admin.securityCenter.chart.singleSummary",
						this.localizer.text("admin.securityCenter.threat.bruteForce"), report.bruteForceTotal()),
				AdminLayoutModel.localizeChartLabels(report.axisLabels(), this.localizer),
				AdminLayoutModel.localizeChartLabels(report.tooltipLabels(), this.localizer),
				List.of(new SecurityChartSeries(this.localizer.text("admin.securityCenter.threat.bruteForce"),
						"var(--warden-chart-2)", "warden-sc-dot-2", report.bruteForceSeries())),
				false,
				true
		);

		SecurityChartModel breachedChart = SecurityChartModel.create(
				this.localizer.text("admin.securityCenter.monitor.breached.title"),
				this.localizer.text("admin.securityCenter.chart.breachedSummary",
						report.breachedWarnTotal(), report.breachedBlockTotal()),
				AdminLayoutModel.localizeChartLabels(report.axisLabels(), this.localizer),
				AdminLayoutModel.localizeChartLabels(report.tooltipLabels(), this.localizer),
				List.of(
						new SecurityChartSeries(this.localizer.text("admin.securityCenter.monitor.breached.warnings"),
								"var(--warden-chart-warn)", "warden-sc-dot-warn", report.breachedWarnSeries()),
						new SecurityChartSeries(this.localizer.text("admin.securityCenter.monitor.breached.blocks"),
								"var(--warden-chart-danger)", "warden-sc-dot-danger", report.breachedBlockSeries())
				),
				true,
				true
		);

		String baseUrl = "/admin/realms/" + realm.name() + "/security-center/threat-monitoring";
		model.addAttribute("layout", createLayout(realm, authentication, csrfToken));
		model.addAttribute("realm", realm);
		model.addAttribute("report", report);
		model.addAttribute("retentionDays", this.securityCenterService.getMetricRetentionDays());
		model.addAttribute("refreshHref", buildFilterUrl(baseUrl, report.range(), report.selectedClientKeys(), report.selectedConnectionKeys()));
		model.addAttribute("botChart", botChart);
		model.addAttribute("ipThrottleChart", ipThrottleChart);
		model.addAttribute("bruteForceChart", bruteForceChart);
		model.addAttribute("breachedChart", breachedChart);
		return "pages/admin/securitycenter/threatMonitoring";
	}

	@GetMapping("/admin/realms/{realm}/security-center/blocked-ips")
	public String blockedIps(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "q", defaultValue = "") String searchQuery,
			@RequestParam(name = "source", defaultValue = "ALL") String sourceRaw,
			@RequestParam(name = "activeOnly", required = false) Boolean activeOnlyParam,
			@RequestParam(name = "filter", defaultValue = "false") boolean filterSubmitted,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		boolean activeOnly = activeOnlyParam != null ? activeOnlyParam : !filterSubmitted;
		populateBlockedIpsModel(model, realm, authentication, csrfToken,
				searchQuery.trim(), normalizeSourceFilter(sourceRaw), activeOnly, page, size,
				false, "", "", "24h", null);
		return "pages/admin/securitycenter/blockedIps";
	}

	@PostMapping("/admin/realms/{realm}/security-center/blocked-ips")
	public String createManualBlock(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "ipAddress", defaultValue = "") String ipAddress,
			@RequestParam(name = "reason", defaultValue = "") String reason,
			@RequestParam(name = "duration", defaultValue = "24h") String duration,
			@RequestParam(name = "q", defaultValue = "") String searchQuery,
			@RequestParam(name = "source", defaultValue = "ALL") String sourceRaw,
			@RequestParam(name = "activeOnly", defaultValue = "true") boolean activeOnly,
			@RequestParam(name = "size", defaultValue = "25") int size,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		String canonicalIp = IpAllowListMatcher.parseSingleIpLiteral(ipAddress);
		if (canonicalIp == null) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateBlockedIpsModel(model, realm, authentication, csrfToken,
					searchQuery.trim(), normalizeSourceFilter(sourceRaw), activeOnly, 0, size,
					true, ipAddress.trim(), reason, duration,
					this.localizer.text("admin.securityCenter.blockedIps.error.invalidIp"));
			return "pages/admin/securitycenter/blockedIps";
		}

		Instant expiresAt = resolveExpiration(duration);
		SecurityActor actor = buildActor(authentication, request);
		this.ipBlockService.createManualBlock(realm.id(), canonicalIp, reason, expiresAt, actor);

		boolean matchesAllowlist = this.settingsService.getAllowLists(realm.id()).ipThrottle().matches(canonicalIp);
		if (matchesAllowlist) {
			redirectAttributes.addFlashAttribute("allowlistWarning",
					this.localizer.text("admin.securityCenter.blockedIps.allowlistWarningBody", canonicalIp));
		}
		redirectAttributes.addFlashAttribute("statusMessage",
				this.localizer.text("admin.securityCenter.blockedIps.status.created", canonicalIp));
		return "redirect:" + buildBlockedIpsRedirect(realm.name(), searchQuery.trim(), normalizeSourceFilter(sourceRaw), activeOnly, 0, size);
	}

	@PostMapping("/admin/realms/{realm}/security-center/blocked-ips/{blockId}/delete")
	public String removeBlock(
			@PathVariable("realm") String realmName,
			@PathVariable("blockId") UUID blockId,
			@RequestParam(name = "q", defaultValue = "") String searchQuery,
			@RequestParam(name = "source", defaultValue = "ALL") String sourceRaw,
			@RequestParam(name = "activeOnly", defaultValue = "true") boolean activeOnly,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		SecurityActor actor = buildActor(authentication, request);
		SecurityIpBlock removed = this.ipBlockService.removeBlock(realm.id(), blockId, actor)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "IP block not found: " + blockId));
		redirectAttributes.addFlashAttribute("statusMessage",
				this.localizer.text("admin.securityCenter.blockedIps.status.removed", removed.ipAddress()));
		return "redirect:" + buildBlockedIpsRedirect(realm.name(), searchQuery.trim(), normalizeSourceFilter(sourceRaw), activeOnly, page, size);
	}

	@GetMapping("/admin/realms/{realm}/security-center/alert-history")
	public String alertHistory(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "status", defaultValue = "ALL") String statusRaw,
			@RequestParam(name = "severity", defaultValue = "ALL") String severityRaw,
			@RequestParam(name = "alertType", defaultValue = "") String alertType,
			@RequestParam(name = "q", defaultValue = "") String searchQuery,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		String normalizedStatus = normalizeStatusFilter(statusRaw);
		String normalizedSeverity = normalizeSeverityFilter(severityRaw);
		String trimmedType = alertType.trim();
		String trimmedQuery = searchQuery.trim();

		SecurityAlertStatus statusEnum = "ALL".equals(normalizedStatus) ? null : SecurityAlertStatus.valueOf(normalizedStatus);
		SecurityAlertSeverity severityEnum = "ALL".equals(normalizedSeverity) ? null : SecurityAlertSeverity.valueOf(normalizedSeverity);

		SecurityAlertPage alertPage = this.alertService.findPageByRealm(
				realm.id(), statusEnum, severityEnum, trimmedType, trimmedQuery, page, size);
		SecurityBadgeCounts badgeCounts = this.securityCenterService.getBadgeCounts(realm.id());
		List<String> availableTypes = this.alertService.findDistinctAlertTypes(realm.id());

		model.addAttribute("layout", createLayout(realm, authentication, csrfToken));
		model.addAttribute("realm", realm);
		model.addAttribute("alertPage", alertPage);
		model.addAttribute("availableAlertTypes", availableTypes);
		model.addAttribute("selectedStatus", normalizedStatus);
		model.addAttribute("selectedSeverity", normalizedSeverity);
		model.addAttribute("selectedAlertType", trimmedType);
		model.addAttribute("searchQuery", trimmedQuery);
		model.addAttribute("lastUpdated", Instant.now());
		model.addAttribute("retentionDays", this.securityCenterService.getMetricRetentionDays());
		model.addAttribute("refreshHref", buildAlertHistoryRedirect(realm.name(), normalizedStatus, normalizedSeverity, trimmedType, trimmedQuery, alertPage.page(), alertPage.pageSize()));
		model.addAttribute("badgeCounts", badgeCounts);
		return "pages/admin/securitycenter/alertHistory";
	}

	@PostMapping("/admin/realms/{realm}/security-center/alert-history/{alertId}/acknowledge")
	public String acknowledgeAlert(
			@PathVariable("realm") String realmName,
			@PathVariable("alertId") UUID alertId,
			@RequestParam(name = "status", defaultValue = "ALL") String statusRaw,
			@RequestParam(name = "severity", defaultValue = "ALL") String severityRaw,
			@RequestParam(name = "alertType", defaultValue = "") String alertType,
			@RequestParam(name = "q", defaultValue = "") String searchQuery,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		SecurityActor actor = buildActor(authentication, request);
		this.alertService.acknowledgeAlert(realm.id(), alertId, actor)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Security alert not found: " + alertId));
		redirectAttributes.addFlashAttribute("statusMessage",
				this.localizer.text("admin.securityCenter.alerts.flash.acknowledged"));
		return "redirect:" + buildAlertHistoryRedirect(realm.name(),
				normalizeStatusFilter(statusRaw), normalizeSeverityFilter(severityRaw), alertType.trim(), searchQuery.trim(), page, size);
	}

	@PostMapping("/admin/realms/{realm}/security-center/alert-history/{alertId}/resolve")
	public String resolveAlert(
			@PathVariable("realm") String realmName,
			@PathVariable("alertId") UUID alertId,
			@RequestParam(name = "status", defaultValue = "ALL") String statusRaw,
			@RequestParam(name = "severity", defaultValue = "ALL") String severityRaw,
			@RequestParam(name = "alertType", defaultValue = "") String alertType,
			@RequestParam(name = "q", defaultValue = "") String searchQuery,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		SecurityActor actor = buildActor(authentication, request);
		this.alertService.resolveAlert(realm.id(), alertId, actor)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Security alert not found: " + alertId));
		redirectAttributes.addFlashAttribute("statusMessage",
				this.localizer.text("admin.securityCenter.alerts.flash.resolved"));
		return "redirect:" + buildAlertHistoryRedirect(realm.name(),
				normalizeStatusFilter(statusRaw), normalizeSeverityFilter(severityRaw), alertType.trim(), searchQuery.trim(), page, size);
	}

	private void populateBlockedIpsModel(
			Model model,
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			String searchQuery,
			String selectedSource,
			boolean activeOnly,
			int page,
			int size,
			boolean openBlockModal,
			String formIpAddress,
			String formReason,
			String formDuration,
			String formError
	) {
		IpBlockSource sourceEnum = "ALL".equals(selectedSource) ? null : IpBlockSource.valueOf(selectedSource);
		SecurityIpBlockPage blockPage = this.ipBlockService.findPageByRealm(
				realm.id(), searchQuery, sourceEnum, activeOnly, page, size);
		IpAllowListMatcher ipThrottleAllowlist = this.settingsService.getAllowLists(realm.id()).ipThrottle();
		Set<String> allowlistedIps = new HashSet<>();
		for (SecurityIpBlock block : blockPage.items()) {
			if (ipThrottleAllowlist.matches(block.ipAddress())) {
				allowlistedIps.add(block.ipAddress());
			}
		}
		SecurityBadgeCounts badgeCounts = this.securityCenterService.getBadgeCounts(realm.id());

		model.addAttribute("layout", createLayout(realm, authentication, csrfToken));
		model.addAttribute("realm", realm);
		model.addAttribute("blockPage", blockPage);
		model.addAttribute("allowlistedIps", allowlistedIps);
		model.addAttribute("searchQuery", searchQuery);
		model.addAttribute("selectedSource", selectedSource);
		model.addAttribute("activeOnly", activeOnly);
		model.addAttribute("lastUpdated", Instant.now());
		model.addAttribute("retentionDays", this.securityCenterService.getMetricRetentionDays());
		model.addAttribute("refreshHref", buildBlockedIpsRedirect(realm.name(), searchQuery, selectedSource, activeOnly, blockPage.page(), blockPage.pageSize()));
		model.addAttribute("badgeCounts", badgeCounts);
		model.addAttribute("openBlockModal", openBlockModal);
		model.addAttribute("formIpAddress", formIpAddress);
		model.addAttribute("formReason", formReason);
		model.addAttribute("formDuration", formDuration);
		model.addAttribute("formError", formError);
		if (!model.containsAttribute("allowlistWarning")) {
			model.addAttribute("allowlistWarning", null);
		}
	}

	private AdminLayoutModel createLayout(Realm realm, Authentication authentication, CsrfToken csrfToken) {
		List<AdminBreadcrumbItem> breadcrumbs = List.of(
				new AdminBreadcrumbItem(CRUMB_SECURITY, null),
				new AdminBreadcrumbItem(CRUMB_SECURITY_CENTER, null)
		);
		return this.layoutSupport.createLayout(ACTIVE_NAV, realm.name(), authentication, csrfToken, breadcrumbs);
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private static SecurityActor buildActor(Authentication authentication, HttpServletRequest request) {
		UUID userId = null;
		String username = null;
		if (authentication != null) {
			username = authentication.getName();
			if (authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
				userId = userDetails.getUserId();
			}
		}
		String ip = request != null ? request.getRemoteAddr() : null;
		String ua = request != null ? request.getHeader("User-Agent") : null;
		return new SecurityActor(userId, username, ip, ua);
	}

	private static Instant resolveExpiration(String duration) {
		if (duration == null) {
			return Instant.now().plus(Duration.ofHours(24));
		}
		return switch (duration.trim().toLowerCase(Locale.ROOT)) {
			case "1h" -> Instant.now().plus(Duration.ofHours(1));
			case "24h" -> Instant.now().plus(Duration.ofHours(24));
			case "7d" -> Instant.now().plus(Duration.ofDays(7));
			case "30d" -> Instant.now().plus(Duration.ofDays(30));
			case "permanent" -> null;
			default -> Instant.now().plus(Duration.ofHours(24));
		};
	}

	private static String normalizeSourceFilter(String raw) {
		if (raw == null || raw.isBlank()) {
			return "ALL";
		}
		String upper = raw.trim().toUpperCase(Locale.ROOT);
		return switch (upper) {
			case "AUTO", "MANUAL" -> upper;
			default -> "ALL";
		};
	}

	private static String normalizeStatusFilter(String raw) {
		if (raw == null || raw.isBlank()) {
			return "ALL";
		}
		String upper = raw.trim().toUpperCase(Locale.ROOT);
		return switch (upper) {
			case "OPEN", "ACKNOWLEDGED", "RESOLVED" -> upper;
			default -> "ALL";
		};
	}

	private static String normalizeSeverityFilter(String raw) {
		if (raw == null || raw.isBlank()) {
			return "ALL";
		}
		String upper = raw.trim().toUpperCase(Locale.ROOT);
		return switch (upper) {
			case "CRITICAL", "HIGH", "MEDIUM", "LOW" -> upper;
			default -> "ALL";
		};
	}

	private static String buildFilterUrl(
			String baseUrl,
			SecurityTimeRange range,
			List<String> clientKeys,
			List<String> connectionKeys
	) {
		StringBuilder sb = new StringBuilder(baseUrl);
		sb.append("?range=").append(range.paramValue());
		for (String key : clientKeys) {
			sb.append("&clientKey=").append(encode(key));
		}
		for (String key : connectionKeys) {
			sb.append("&connectionKey=").append(encode(key));
		}
		return sb.toString();
	}

	private static String buildBlockedIpsRedirect(
			String realmName,
			String q,
			String source,
			boolean activeOnly,
			int page,
			int size
	) {
		StringBuilder sb = new StringBuilder("/admin/realms/").append(realmName).append("/security-center/blocked-ips");
		sb.append("?source=").append(source).append("&activeOnly=").append(activeOnly)
				.append("&page=").append(Math.max(0, page)).append("&size=").append(size);
		if (q != null && !q.isEmpty()) {
			sb.append("&q=").append(encode(q));
		}
		return sb.toString();
	}

	private static String buildAlertHistoryRedirect(
			String realmName,
			String status,
			String severity,
			String alertType,
			String q,
			int page,
			int size
	) {
		StringBuilder sb = new StringBuilder("/admin/realms/").append(realmName).append("/security-center/alert-history");
		sb.append("?status=").append(status).append("&severity=").append(severity)
				.append("&page=").append(Math.max(0, page)).append("&size=").append(size);
		if (alertType != null && !alertType.isEmpty()) {
			sb.append("&alertType=").append(encode(alertType));
		}
		if (q != null && !q.isEmpty()) {
			sb.append("&q=").append(encode(q));
		}
		return sb.toString();
	}

	private static String encode(String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8);
	}

}
