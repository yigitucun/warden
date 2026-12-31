package com.yigitucun.warden.admin.web;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.ActivityRange;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.application.DailyActivityPoint;
import com.yigitucun.warden.audit.application.RealmActivityReport;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.aot.WardenRuntimeHints;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.predicate.RuntimeHintsPredicates;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class AdminControllerIntegrationTest extends AbstractIntegrationTest {

	private static final String VALID_PASSWORD = "correct-horse-battery-staple";

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private OAuth2ClientService oauth2ClientService;

	@Autowired
	private JwkKeyService jwkKeyService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private WardenLocalizer localizer;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;

	@BeforeEach
	void setUp() {
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role masterAdminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User masterAdmin = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		credentialService.setPassword(masterRealm.id(), masterAdmin.id(), VALID_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), masterAdmin.id(), masterAdminRole.id());

		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");
		alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		credentialService.setPassword(acmeRealm.id(), alice.id(), VALID_PASSWORD);
		oauth2ClientService.create(acmeRealm.id(), "acme-web", new OAuth2ClientSettings(
				"Acme Web",
				List.of(OAuth2ClientService.AUTH_METHOD_NONE),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
				List.of("https://acme.test/callback"),
				List.of(),
				List.of("openid", "profile"),
				true,
				false,
				300,
				3600
		));
		jwkKeyService.generateKey(acmeRealm.id());
	}

	@AfterEach
	void tearDown() {
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :realmId")
						.param("realmId", realm.id())
						.update();
				jdbcClient.sql("DELETE FROM roles WHERE realm_id = :realmId")
						.param("realmId", realm.id())
						.update();
				oauth2ClientService.findAllByRealm(realm.id())
						.forEach(client -> oauth2ClientService.delete(realm.id(), client.id()));
				userService.findAllByRealm(realm.id()).forEach(user -> {
					credentialService.deleteAllForUser(realm.id(), user.id());
					userService.delete(realm.id(), user.id());
				});
				realmService.delete(realm.id());
			}
		}
		userService.findAllByRealm(masterRealm.id()).forEach(user -> {
			credentialService.deleteAllForUser(masterRealm.id(), user.id());
			userService.delete(masterRealm.id(), user.id());
		});
		jdbcClient.sql("DELETE FROM roles").update();
	}

	@Test
	void unauthenticatedAccessToAdminRedirectsToMasterLogin() throws Exception {
		mockMvc.perform(get("/admin"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/master/login"));

		mockMvc.perform(get("/admin/realms"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/master/login"));
	}

	@Test
	void staticJsAssetsArePubliclyAccessible() throws Exception {
		mockMvc.perform(get("/js/htmx.min.js"))
				.andExpect(status().isOk());
		mockMvc.perform(get("/js/basecoat.min.js"))
				.andExpect(status().isOk());
		mockMvc.perform(get("/js/sidebar.min.js"))
				.andExpect(status().isOk());
	}

	@Test
	void trailingSlashRedirectsToAdminOverview() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		mockMvc.perform(get("/admin/").cookie(sessionCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin"));
	}

	@Test
	void nonAdminUsersReceiveForbiddenOnAdminEndpoints() throws Exception {
		Role acmeAdminRole = roleService.create(acmeRealm.id(), Role.ADMIN_ROLE_NAME, "Acme admin");
		roleService.assignRoleToUser(acmeRealm.id(), alice.id(), acmeAdminRole.id());
		Cookie aliceCookie = login("acme", "alice");

		mockMvc.perform(get("/admin").cookie(aliceCookie))
				.andExpect(status().isForbidden());
		mockMvc.perform(get("/admin/realms/acme/roles").cookie(aliceCookie))
				.andExpect(status().isForbidden());

		User regularMasterUser = userService.create(masterRealm.id(), "viewer", "viewer@master.test", "Master", "Viewer");
		credentialService.setPassword(masterRealm.id(), regularMasterUser.id(), VALID_PASSWORD);
		Cookie viewerCookie = login("master", "viewer");

		mockMvc.perform(get("/admin").cookie(viewerCookie))
				.andExpect(status().isForbidden());
	}

	@Test
	void authenticatedUserRendersAdminLayoutAndOverviewMetrics() throws Exception {
		Cookie sessionCookie = loginAsMasterAdmin();

		mockMvc.perform(get("/admin").param("realm", acmeRealm.name()).cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<title>Overview - Warden Admin</title>")))
				.andExpect(content().string(containsString("src=\"/js/htmx.min.js?v=")))
				.andExpect(content().string(containsString("src=\"/js/basecoat.min.js?v=")))
				.andExpect(content().string(containsString("src=\"/js/sidebar.min.js?v=")))
				.andExpect(content().string(containsString("src=\"/js/activity-metrics.min.js?v=")))
				.andExpect(content().string(not(containsString("metrics-engine.min.js"))))
				.andExpect(content().string(not(containsString("metrics-ui.min.js"))))
				.andExpect(content().string(not(containsString("activity-charts.js"))))
				.andExpect(content().string(not(containsString("https://unpkg.com"))))
				.andExpect(content().string(not(containsString("https://cdn."))))
				.andExpect(content().string(containsString("id=\"sidebar\"")))
				.andExpect(content().string(containsString("w-64 border-r bg-sidebar")))
				.andExpect(content().string(containsString("hx-boost=\"true\"")))
				.andExpect(content().string(containsString("hx-boost=\"false\"")))
				.andExpect(content().string(containsString("id=\"active-realm-select\"")))
				.andExpect(content().string(containsString("id=\"warden-command-trigger\"")))
				.andExpect(content().string(containsString("data-sidebar-search=\"true\"")))
				.andExpect(content().string(not(containsString("Search or jump to..."))))
				.andExpect(content().string(containsString("id=\"warden-command-dialog\"")))
				.andExpect(content().string(containsString("id=\"quick-create-menu\"")))
				.andExpect(content().string(containsString("id=\"discovery-popover\"")))
				.andExpect(content().string(containsString("id=\"user-menu\"")))
				.andExpect(content().string(containsString("id=\"avatar-dropdown-trigger\"")))
				.andExpect(content().string(containsString("id=\"avatar-dropdown-menu\"")))
				.andExpect(content().string(containsString("class=\"avatar\"")))
				.andExpect(content().string(containsString("data-variant=\"destructive\"")))
				.andExpect(content().string(containsString("method=\"post\" action=\"/realms/master/logout\" hx-boost=\"false\"")))
				.andExpect(content().string(containsString("name=\"_csrf\"")))
				.andExpect(content().string(containsString("src=\"/js/command.min.js?v=")))
				.andExpect(content().string(containsString("src=\"/js/popover.min.js?v=")))
				.andExpect(content().string(containsString("src=\"/js/dropdown-menu.min.js?v=")))
				.andExpect(content().string(not(containsString("data-theme-toggle"))))
				.andExpect(content().string(containsString("Manage Realms")))
				.andExpect(content().string(containsString("Overview")))
				.andExpect(content().string(containsString("Organizations")))
				.andExpect(content().string(containsString("Directory")))
				.andExpect(content().string(containsString("Users")))
				.andExpect(content().string(containsString("Invitations")))
				.andExpect(content().string(containsString("Groups")))
				.andExpect(content().string(containsString("Roles")))
				.andExpect(content().string(containsString("Clients")))
				.andExpect(content().string(containsString("APIs")))
				.andExpect(content().string(containsString("Identity Providers")))
				.andExpect(content().string(containsString("Security Center")))
				.andExpect(content().string(containsString("Audit Logs")))
				.andExpect(content().string(containsString("Settings")))
				.andExpect(content().string(containsString("Mail")))
				.andExpect(content().string(containsString("Email Templates")))
				.andExpect(content().string(containsString("Branding")))
				.andExpect(content().string(containsString("Forward Auth")))
				.andExpect(content().string(containsString("Webhooks")))
				.andExpect(content().string(containsString("Multi-factor Auth")))
				.andExpect(content().string(containsString("Attack Protection")))
				.andExpect(content().string(containsString("Signing Keys")))
				.andExpect(content().string(containsString("Sessions")))
				.andExpect(content().string(containsString("aria-current=\"page\"")))
				.andExpect(content().string(containsString("h-14 shrink-0 border-b px-3 sm:px-6")))
				.andExpect(content().string(containsString("admin")))
				.andExpect(content().string(containsString("action=\"/realms/master/logout\"")))
				.andExpect(content().string(containsString("id=\"main-content\"")))
				.andExpect(content().string(containsString("max-w-6xl mx-auto px-6 py-6")))
				.andExpect(content().string(containsString("Total Users")))
				.andExpect(content().string(containsString("OAuth2 Clients")))
				.andExpect(content().string(containsString("Active Sessions")))
				.andExpect(content().string(containsString("Identity Providers")))
				.andExpect(content().string(containsString("Daily Active Users")))
				.andExpect(content().string(containsString("Successful Logins")))
				.andExpect(content().string(containsString("Signups")))
				.andExpect(content().string(containsString("Failed Logins")))
				.andExpect(content().string(containsString("id=\"activity-chart-data\"")))
				.andExpect(content().string(containsString("Acme Corp")));

		// Non-chart pages do not load chart scripts
		String realmsHtml = mockMvc.perform(get("/admin/realms").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("/js/activity-metrics.min.js"))))
				.andExpect(content().string(containsString("class=\"warden-table-card\"")))
				.andReturn()
				.getResponse()
				.getContentAsString();
		String realmsSidebarHtml = realmsHtml.substring(realmsHtml.indexOf("<aside id=\"sidebar\""), realmsHtml.indexOf("</aside>"));
		assertThat(realmsSidebarHtml).containsPattern("href=\"/admin/realms\"\\s+aria-current=\"page\"");

		// Verify unified toolbar-outside-card layout on list views
		mockMvc.perform(get("/admin/realms/" + acmeRealm.name() + "/users").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("class=\"warden-table-toolbar\"")))
				.andExpect(content().string(containsString("class=\"warden-table-card\"")))
				.andExpect(content().string(not(containsString("border-b px-4 py-3 flex flex-col gap-2"))));

		mockMvc.perform(get("/admin/realms/" + acmeRealm.name() + "/clients").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("border-b px-4 py-3 flex flex-col gap-2"))));

		mockMvc.perform(get("/admin/realms/" + acmeRealm.name() + "/roles").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("border-b px-4 py-3 flex flex-col gap-2"))));

		mockMvc.perform(get("/admin/realms/" + acmeRealm.name() + "/groups").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("border-b px-4 py-3 flex flex-col gap-2"))));

		// Verify 5 balanced collapsible groups + Global Platform footer + zero-flicker SSR auto-expand
		String overviewHtml = mockMvc.perform(get("/admin").param("realm", acmeRealm.name()).cookie(sessionCookie))
				.andExpect(status().isOk())
				.andReturn()
				.getResponse()
				.getContentAsString();
		String overviewSidebar = overviewHtml.substring(overviewHtml.indexOf("<aside id=\"sidebar\""), overviewHtml.indexOf("</aside>"));
		int searchIdx = overviewSidebar.indexOf("data-sidebar-search=\"true\"");
		int overviewNavIdx = overviewSidebar.indexOf("href=\"/admin?realm=" + acmeRealm.name() + "\"", searchIdx);
		int directoryIdx = overviewSidebar.indexOf("data-sidebar-group=\"directory\"", overviewNavIdx);
		int applicationsIdx = overviewSidebar.indexOf("data-sidebar-group=\"applications\"", directoryIdx);
		int securityIdx = overviewSidebar.indexOf("data-sidebar-group=\"security\"", applicationsIdx);
		int monitoringIdx = overviewSidebar.indexOf("data-sidebar-group=\"monitoring\"", securityIdx);
		int configurationIdx = overviewSidebar.indexOf("data-sidebar-group=\"configuration\"", monitoringIdx);
		int globalSectionIdx = overviewSidebar.indexOf("data-sidebar-section=\"global\"", configurationIdx);
		int realmsNavIdx = overviewSidebar.indexOf("href=\"/admin/realms\"", globalSectionIdx);
		assertThat(searchIdx).isPositive().isLessThan(overviewNavIdx);
		assertThat(overviewNavIdx).isLessThan(directoryIdx);
		assertThat(directoryIdx).isLessThan(applicationsIdx);
		assertThat(applicationsIdx).isLessThan(securityIdx);
		assertThat(securityIdx).isLessThan(monitoringIdx);
		assertThat(monitoringIdx).isLessThan(configurationIdx);
		assertThat(configurationIdx).isLessThan(globalSectionIdx);
		assertThat(globalSectionIdx).isLessThan(realmsNavIdx);
		assertThat(overviewSidebar)
				.contains("data-keep-mobile-sidebar-open=\"true\"")
				.contains("href=\"/admin/realms/" + acmeRealm.name() + "/organizations\"")
				.contains("href=\"/admin/realms/" + acmeRealm.name() + "/permissions\"")
				.contains("href=\"/admin/realms/" + acmeRealm.name() + "/waitlist\"")
				.contains("href=\"/admin/realms/" + acmeRealm.name() + "/access-rules\"")
				.contains("href=\"/admin/realms/" + acmeRealm.name() + "/delegated-admins\"");

		// Verify SSR auto-expand on an active group (clients -> applications expanded, others collapsed)
		String clientsHtml = mockMvc.perform(get("/admin/realms/" + acmeRealm.name() + "/clients").cookie(sessionCookie))
				.andExpect(status().isOk())
				.andReturn()
				.getResponse()
				.getContentAsString();
		String clientsSidebar = clientsHtml.substring(clientsHtml.indexOf("<aside id=\"sidebar\""), clientsHtml.indexOf("</aside>"));
		assertThat(clientsSidebar)
				.contains("data-sidebar-group=\"applications\"")
				.containsPattern("id=\"admin-nav-applications\"[^>]*aria-expanded=\"true\"")
				.containsPattern("<ul id=\"admin-nav-list-applications\"\\s*>")
				.containsPattern("id=\"admin-nav-directory\"[^>]*aria-expanded=\"false\"")
				.containsPattern("<ul id=\"admin-nav-list-directory\"[^>]*class=\"hidden\"[^>]*hidden>")
				.containsPattern("id=\"admin-nav-security\"[^>]*aria-expanded=\"false\"")
				.containsPattern("id=\"admin-nav-monitoring\"[^>]*aria-expanded=\"false\"")
				.containsPattern("id=\"admin-nav-configuration\"[^>]*aria-expanded=\"false\"");

		int headerStart = overviewHtml.indexOf("<header class=\"relative z-10");
		int headerEnd = overviewHtml.indexOf("</header>", headerStart);
		String headerHtml = overviewHtml.substring(headerStart, headerEnd);
		assertThat(headerHtml).doesNotContain("warden-command-trigger");
		assertThat(headerHtml).doesNotContain("data-command-open");
	}

	@Test
	void overviewActivityTimeSeriesRespectsRangesZeroFillsEmptyDaysAndIsolatesRealms() throws Exception {
		Cookie sessionCookie = loginAsMasterAdmin();

		LocalDate todayUtc = LocalDate.now(ZoneOffset.UTC);
		Instant todayNoon = todayUtc.atTime(12, 0).toInstant(ZoneOffset.UTC);
		Instant threeDaysAgoNoon = todayUtc.minusDays(3).atTime(12, 0).toInstant(ZoneOffset.UTC);

		// Today in acme: 2 successful logins by same user (DAU=1, logins=2), 1 signup, 1 failed login
		insertAuditEvent(acmeRealm.id(), alice.id(), alice.username(), AuditAction.LOGIN_SUCCESS, todayNoon);
		insertAuditEvent(acmeRealm.id(), alice.id(), alice.username(), AuditAction.LOGIN_SUCCESS, todayNoon.plusSeconds(60));
		insertAuditEvent(acmeRealm.id(), alice.id(), alice.username(), AuditAction.USER_REGISTERED, todayNoon.plusSeconds(120));
		insertAuditEvent(acmeRealm.id(), null, "baduser", AuditAction.LOGIN_FAILURE, todayNoon.plusSeconds(180));
		// 3 days ago in acme: 1 federated login success
		insertAuditEvent(acmeRealm.id(), alice.id(), alice.username(), AuditAction.FEDERATED_LOGIN_SUCCESS, threeDaysAgoNoon);
		// Today in globex: must NOT appear in acme metrics
		insertAuditEvent(globexRealm.id(), UUID.randomUUID(), "globex-user", AuditAction.LOGIN_SUCCESS, todayNoon);

		RealmActivityReport report7 = auditLogService.getRealmActivity(acmeRealm.id(), ActivityRange.DAYS_7);
		assertThat(report7.dailyPoints()).hasSize(7);
		assertThat(report7.totalDailyActiveUsers()).isEqualTo(2);
		assertThat(report7.totalSuccessfulLogins()).isEqualTo(3);
		assertThat(report7.totalSignups()).isEqualTo(1);
		assertThat(report7.totalFailedLogins()).isEqualTo(1);

		DailyActivityPoint todayPoint = report7.dailyPoints().getLast();
		assertThat(todayPoint.date()).isEqualTo(todayUtc);
		assertThat(todayPoint.dailyActiveUsers()).isEqualTo(1);
		assertThat(todayPoint.successfulLogins()).isEqualTo(2);
		assertThat(todayPoint.signups()).isEqualTo(1);
		assertThat(todayPoint.failedLogins()).isEqualTo(1);

		DailyActivityPoint yesterdayPoint = report7.dailyPoints().get(report7.dailyPoints().size() - 2);
		assertThat(yesterdayPoint.date()).isEqualTo(todayUtc.minusDays(1));
		assertThat(yesterdayPoint.dailyActiveUsers()).isZero();
		assertThat(yesterdayPoint.successfulLogins()).isZero();
		assertThat(yesterdayPoint.signups()).isZero();
		assertThat(yesterdayPoint.failedLogins()).isZero();

		assertThat(auditLogService.getRealmActivity(acmeRealm.id(), ActivityRange.DAYS_30).dailyPoints()).hasSize(30);
		assertThat(auditLogService.getRealmActivity(acmeRealm.id(), ActivityRange.DAYS_90).dailyPoints()).hasSize(90);

		MvcResult htmlResult = mockMvc.perform(get("/admin")
						.param("realm", acmeRealm.name())
						.param("range", "7d")
						.cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Last 7 days")))
				.andExpect(content().string(containsString("Last 30 days")))
				.andExpect(content().string(containsString("Last 90 days")))
				.andExpect(content().string(containsString("/admin/realms/acme/audit-logs?action=USER_REGISTERED")))
				.andExpect(content().string(containsString("/admin/realms/acme/audit-logs?action=LOGIN_FAILURE")))
				.andReturn();

		String html = htmlResult.getResponse().getContentAsString();
		int basecoatIdx = html.indexOf("/js/basecoat.min.js");
		int activityMetricsIdx = html.indexOf("/js/activity-metrics.min.js");
		assertThat(basecoatIdx).isGreaterThan(0);
		assertThat(activityMetricsIdx).isGreaterThan(basecoatIdx);
	}

	private void insertAuditEvent(UUID realmId, UUID actorUserId, String actorUsername, AuditAction action, Instant createdAt) {
		jdbcClient.sql("""
				INSERT INTO audit_logs (id, realm_id, actor_user_id, actor_username, action, created_at)
				VALUES (:id, :realmId, :actorUserId, :actorUsername, :action, :createdAt)
				""")
				.param("id", UUID.randomUUID())
				.param("realmId", realmId)
				.param("actorUserId", actorUserId)
				.param("actorUsername", actorUsername)
				.param("action", action.name())
				.param("createdAt", Timestamp.from(createdAt))
				.update();
	}

	@Test
	void realmSelectorSwitchesActiveRealmAndRejectsUnknownRealm() throws Exception {
		Cookie sessionCookie = loginAsAlice();

		mockMvc.perform(get("/admin").param("realm", globexRealm.name()).cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Globex Inc")))
				.andExpect(content().string(containsString("href=\"/admin/realms/globex/users\"")))
				.andExpect(content().string(containsString("href=\"/admin/realms/globex/clients\"")))
				.andExpect(content().string(containsString("href=\"/admin/realms/globex/keys\"")));

		mockMvc.perform(get("/admin").param("realm", "unknown-realm").cookie(sessionCookie))
				.andExpect(status().isNotFound());
	}

	@Test
	void i18nLocalizerAndLoginTemplateResolveMessagesFromBundle() throws Exception {
		assertThat(localizer.lookup("login.action.signIn")).isEqualTo("Sign in");
		assertThat(localizer.text("login.pageTitle", "Acme Corp")).isEqualTo("Sign in - Acme Corp");
		assertThat(localizer.text("admin.pageTitle", "Overview")).isEqualTo("Overview - Warden Admin");
		assertThat(localizer.lookup("nonexistent.key")).isEqualTo("nonexistent.key");

		mockMvc.perform(get("/realms/acme/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<title>Sign in - Acme Corp</title>")))
				.andExpect(content().string(containsString("Sign in to your account")))
				.andExpect(content().string(containsString("Username")))
				.andExpect(content().string(containsString("Password")))
				.andExpect(content().string(containsString("Sign in")));
	}

	@Test
	void runtimeHintsIncludeMessagesResourcePattern() {
		RuntimeHints hints = new RuntimeHints();
		new WardenRuntimeHints().registerHints(hints, getClass().getClassLoader());

		assertThat(RuntimeHintsPredicates.resource().forResource("messages.properties")).accepts(hints);
		assertThat(RuntimeHintsPredicates.resource().forResource("messages_tr.properties")).accepts(hints);
	}

	private Cookie loginAsAlice() throws Exception {
		return loginAsMasterAdmin();
	}

	private Cookie loginAsMasterAdmin() throws Exception {
		return login("master", "admin");
	}

	private Cookie login(String realmName, String username) throws Exception {
		MvcResult loginResult = mockMvc.perform(post("/realms/" + realmName + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", VALID_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		Cookie sessionCookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

}
