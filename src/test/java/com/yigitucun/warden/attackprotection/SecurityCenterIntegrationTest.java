package com.yigitucun.warden.attackprotection;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.attackprotection.application.SecurityAlertPage;
import com.yigitucun.warden.attackprotection.application.SecurityAlertService;
import com.yigitucun.warden.attackprotection.application.SecurityCenterService;
import com.yigitucun.warden.attackprotection.application.SecurityCenterService.SecurityCenterOverviewReport;
import com.yigitucun.warden.attackprotection.application.SecurityCenterService.SecurityCenterThreatMonitoringReport;
import com.yigitucun.warden.attackprotection.application.SecurityIpBlockService;
import com.yigitucun.warden.attackprotection.domain.IpBlockSource;
import com.yigitucun.warden.attackprotection.domain.SecurityAlert;
import com.yigitucun.warden.attackprotection.domain.SecurityAlertSeverity;
import com.yigitucun.warden.attackprotection.domain.SecurityAlertStatus;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.domain.SecurityIpBlock;
import com.yigitucun.warden.attackprotection.domain.SecurityTimeRange;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityAlertRepository;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityIpBlockRepository;
import com.yigitucun.warden.attackprotection.application.ClientKeyResolver;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.cache.infrastructure.PgCacheInvalidationListener;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.jdbc.autoconfigure.JdbcConnectionDetails;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.PlatformTransactionManager;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class SecurityCenterIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "Admin-Correct-Password-123!";
	private static final Pattern INLINE_SCRIPT_PATTERN = Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_HANDLER_PATTERN = Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private SecurityCenterService securityCenterService;

	@Autowired
	private SecurityIpBlockService ipBlockService;

	@Autowired
	private SecurityIpBlockRepository ipBlockRepository;

	@Autowired
	private SecurityAlertService alertService;

	@Autowired
	private SecurityAlertRepository alertRepository;

	@Autowired
	private JdbcConnectionDetails connectionDetails;

	@Autowired
	private PlatformTransactionManager transactionManager;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm realmA;
	private Realm realmB;

	@BeforeEach
	void setUp() {
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = this.roleService.getOrCreate(this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = this.userService.findByUsername(this.masterRealm.id(), "admin")
				.orElseGet(() -> this.userService.create(this.masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		this.userService.unlock(this.masterRealm.id(), admin.id());
		this.credentialService.setPassword(this.masterRealm.id(), admin.id(), ADMIN_PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), admin.id(), adminRole.id());

		String suffix = UUID.randomUUID().toString().substring(0, 6);
		this.realmA = this.realmService.create("sc-a-" + suffix, "Realm A");
		this.realmB = this.realmService.create("sc-b-" + suffix, "Realm B");
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
		this.jdbcClient.sql("DELETE FROM user_roles").update();
		this.jdbcClient.sql("DELETE FROM roles").update();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.clientService.findAllByRealm(realm.id()).forEach(c -> this.clientService.delete(realm.id(), c.id()));
				this.userService.findAllByRealm(realm.id()).forEach(u -> {
					this.credentialService.deleteAllForUser(realm.id(), u.id());
					this.userService.delete(realm.id(), u.id());
				});
				this.realmService.delete(realm.id());
			}
		}
		this.userService.findAllByRealm(this.masterRealm.id()).forEach(u -> {
			this.credentialService.deleteAllForUser(this.masterRealm.id(), u.id());
			this.userService.delete(this.masterRealm.id(), u.id());
		});
	}

	@Test
	void timeRangesFillMissingBucketsWithZeroAndRespectClientAndConnectionFilters() {
		this.clientService.create(this.realmA.id(), "web-portal", new OAuth2ClientSettings(
				"Web Portal",
				List.of(OAuth2ClientService.AUTH_METHOD_NONE),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
				List.of("https://portal.example.com/callback"),
				List.of(),
				List.of("openid"),
				true, false, 900, 3600
		));

		Instant nowHour = Instant.now().truncatedTo(ChronoUnit.HOURS);
		insertBucket(this.realmA.id(), nowHour.minus(2, ChronoUnit.HOURS), SecurityEventType.IP_THROTTLE_BLOCK, "web-portal", "password", 5);
		insertBucket(this.realmA.id(), nowHour.minus(1, ChronoUnit.HOURS), SecurityEventType.BRUTE_FORCE_LOCKOUT, "mobile-app", "passkey", 2);
		insertBucket(this.realmA.id(), nowHour.minus(1, ChronoUnit.HOURS), SecurityEventType.BREACHED_PASSWORD_WARN, "web-portal", "signup", 3);
		insertBucket(this.realmA.id(), nowHour.minus(1, ChronoUnit.HOURS), SecurityEventType.BREACHED_PASSWORD_BLOCK, "web-portal", "password_reset", 1);
		insertBucket(this.realmA.id(), nowHour.minus(1, ChronoUnit.HOURS), SecurityEventType.LOGIN_SUCCESS, "web-portal", "password", 7);
		// Cross-realm row in Realm B must never leak into Realm A
		insertBucket(this.realmB.id(), nowHour.minus(1, ChronoUnit.HOURS), SecurityEventType.IP_THROTTLE_BLOCK, "web-portal", "password", 99);

		// Verify exact slot counts across all 4 ranges
		assertThat(this.securityCenterService.getOverview(this.realmA.id(), SecurityTimeRange.LAST_24H, List.of(), List.of()).ipThrottleSeries()).hasSize(24);
		assertThat(this.securityCenterService.getOverview(this.realmA.id(), SecurityTimeRange.LAST_7D, List.of(), List.of()).ipThrottleSeries()).hasSize(28);
		assertThat(this.securityCenterService.getOverview(this.realmA.id(), SecurityTimeRange.LAST_30D, List.of(), List.of()).ipThrottleSeries()).hasSize(30);
		assertThat(this.securityCenterService.getOverview(this.realmA.id(), SecurityTimeRange.LAST_90D, List.of(), List.of()).ipThrottleSeries()).hasSize(90);

		SecurityCenterOverviewReport all = this.securityCenterService.getOverview(
				this.realmA.id(), SecurityTimeRange.LAST_24H, List.of(), List.of());
		assertThat(all.ipThrottleTotal()).isEqualTo(5L);
		assertThat(all.bruteForceTotal()).isEqualTo(2L);
		assertThat(all.breachedPasswordTotal()).isEqualTo(4L);
		assertThat(all.totalThreats()).isEqualTo(11L);
		assertThat(all.loginSuccessTotal()).isEqualTo(7L);
		assertThat(all.topApplications()).anySatisfy(app -> {
			assertThat(app.key()).isEqualTo("web-portal");
			assertThat(app.label()).isEqualTo("Web Portal");
			assertThat(app.count()).isEqualTo(16L);
		});
		assertThat(all.topConnections()).anySatisfy(conn -> {
			assertThat(conn.key()).isEqualTo("password");
			assertThat(conn.label()).isEqualTo("Password");
			assertThat(conn.count()).isEqualTo(12L);
		});

		// Filter by clientKey
		SecurityCenterOverviewReport filteredClient = this.securityCenterService.getOverview(
				this.realmA.id(), SecurityTimeRange.LAST_24H, List.of("web-portal"), List.of());
		assertThat(filteredClient.ipThrottleTotal()).isEqualTo(5L);
		assertThat(filteredClient.bruteForceTotal()).isZero();
		assertThat(filteredClient.breachedPasswordTotal()).isEqualTo(4L);

		// Filter by connectionKey
		SecurityCenterOverviewReport filteredConn = this.securityCenterService.getOverview(
				this.realmA.id(), SecurityTimeRange.LAST_24H, List.of(), List.of("passkey"));
		assertThat(filteredConn.totalThreats()).isEqualTo(2L);
		assertThat(filteredConn.bruteForceTotal()).isEqualTo(2L);
		assertThat(filteredConn.ipThrottleTotal()).isZero();

		// Threat Monitoring separates breached warnings and blocks
		SecurityCenterThreatMonitoringReport monitoring = this.securityCenterService.getThreatMonitoring(
				this.realmA.id(), SecurityTimeRange.LAST_24H, List.of(), List.of());
		assertThat(monitoring.breachedWarnTotal()).isEqualTo(3L);
		assertThat(monitoring.breachedBlockTotal()).isEqualTo(1L);
	}

	@Test
	void topSourceIpsAggregateFromAlertsAndReflectActiveBlockStatusAndRealmIsolation() {
		Instant now = Instant.now();
		this.alertRepository.insert(new SecurityAlert(
				null, this.realmA.id(), "IP_THROTTLE_BLOCK", SecurityAlertSeverity.HIGH, SecurityAlertStatus.OPEN,
				"IP A1", "Hit 1", null, "198.51.100.10", "web-portal", "{\"k\":1}", 4L, now.minusSeconds(120), now, null, null, null, null));
		this.alertRepository.insert(new SecurityAlert(
				null, this.realmA.id(), "BRUTE_FORCE_LOCKOUT", SecurityAlertSeverity.HIGH, SecurityAlertStatus.RESOLVED,
				"IP A2", "Hit 2", "alice", "198.51.100.10", "web-portal", null, 3L, now.minusSeconds(60), now, null, null, "admin", now));
		this.alertRepository.insert(new SecurityAlert(
				null, this.realmA.id(), "IP_THROTTLE_BLOCK", SecurityAlertSeverity.MEDIUM, SecurityAlertStatus.OPEN,
				"IP Other", "Hit 3", null, "203.0.113.5", null, null, 2L, now, now, null, null, null, null));
		this.alertRepository.insert(new SecurityAlert(
				null, this.realmB.id(), "IP_THROTTLE_BLOCK", SecurityAlertSeverity.CRITICAL, SecurityAlertStatus.OPEN,
				"Realm B IP", "Should not leak", null, "192.0.2.99", null, null, 50L, now, now, null, null, null, null));

		// Block 198.51.100.10 in Realm A only
		this.ipBlockService.createManualBlock(
				this.realmA.id(), "198.51.100.10", "Abuse", now.plus(Duration.ofHours(1)), "admin");

		SecurityCenterOverviewReport report = this.securityCenterService.getOverview(
				this.realmA.id(), SecurityTimeRange.LAST_24H, List.of(), List.of());
		assertThat(report.topIpAddresses()).hasSize(2);
		assertThat(report.topIpAddresses().getFirst().ipAddress()).isEqualTo("198.51.100.10");
		assertThat(report.topIpAddresses().getFirst().count()).isEqualTo(7L);
		assertThat(report.topIpAddresses().getFirst().activelyBlocked()).isTrue();
		assertThat(report.topIpAddresses().get(1).ipAddress()).isEqualTo("203.0.113.5");
		assertThat(report.topIpAddresses().get(1).activelyBlocked()).isFalse();
	}

	@Test
	void manualIpBlockValidatesStrictlyInvalidatesCacheAndEmitsAuditEvents() throws Exception {
		assertThatThrownBy(() -> this.ipBlockService.createManualBlock(
				this.realmA.id(), "10.0.0.0/8", "CIDR rejected", null, "admin"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> this.ipBlockService.createManualBlock(
				this.realmA.id(), "evil.example.com", "Hostname rejected", null, "admin"))
				.isInstanceOf(IllegalArgumentException.class);

		CountDownLatch blockInvalidatedLatch = new CountDownLatch(2);
		CacheInvalidationService nodeBInvalidation = new CacheInvalidationService(null, false);
		SecurityIpBlockService nodeBBlocks = new SecurityIpBlockService(
				this.ipBlockRepository, nodeBInvalidation, this.auditLogService, this.transactionManager);
		CacheInvalidationService tracker = new CacheInvalidationService(null, false);
		tracker.register(CacheInvalidationService.CACHE_SECURITY_IP_BLOCKS, key -> {
			nodeBInvalidation.dispatch(CacheInvalidationService.CACHE_SECURITY_IP_BLOCKS + ":" + key);
			if (key.startsWith(this.realmA.id() + "/")) {
				blockInvalidatedLatch.countDown();
			}
		});
		PgCacheInvalidationListener listener = new PgCacheInvalidationListener(
				this.connectionDetails.getJdbcUrl(),
				this.connectionDetails.getUsername(),
				this.connectionDetails.getPassword(),
				tracker,
				true
		);

		try {
			listener.start();
			assertThat(listener.awaitListening(Duration.ofSeconds(5))).isTrue();

			String fullIpv6 = "2001:0db8:0000:0000:0000:0000:0000:0001";
			String canonicalIpv6 = "2001:db8::1";
			assertThat(nodeBBlocks.findActiveBlock(this.realmA.id(), canonicalIpv6)).isEmpty();

			// Create temporary IPv6 block, then update to permanent
			SecurityIpBlock created = this.ipBlockService.createManualBlock(
					this.realmA.id(), fullIpv6, "Botnet", Instant.now().plus(Duration.ofHours(2)), "admin");
			assertThat(created.ipAddress()).isEqualTo(canonicalIpv6);
			assertThat(created.source()).isEqualTo(IpBlockSource.MANUAL);

			SecurityIpBlock permanent = this.ipBlockService.createManualBlock(
					this.realmA.id(), canonicalIpv6, "Persistent botnet", null, "admin");
			assertThat(permanent.expiresAt()).isNull();

			assertThat(blockInvalidatedLatch.await(5, TimeUnit.SECONDS)).isTrue();
			assertThat(nodeBBlocks.findActiveBlock(this.realmA.id(), fullIpv6)).isPresent();
			// Realm B must not see Realm A's block
			assertThat(nodeBBlocks.findActiveBlock(this.realmB.id(), canonicalIpv6)).isEmpty();
			assertThat(this.ipBlockService.removeBlock(this.realmB.id(), permanent.id(), "admin")).isEmpty();

			// Remove block in Realm A
			assertThat(this.ipBlockService.removeBlock(this.realmA.id(), permanent.id(), "admin")).isPresent();
			assertThat(this.ipBlockRepository.findByRealmIdAndId(this.realmA.id(), permanent.id())).isEmpty();

			List<AuditLog> createdAudits = this.auditLogService.findPageByRealm(
					this.realmA.id(), AuditAction.IP_BLOCK_CREATED.name(), 0, 10).items();
			List<AuditLog> removedAudits = this.auditLogService.findPageByRealm(
					this.realmA.id(), AuditAction.IP_BLOCK_REMOVED.name(), 0, 10).items();
			assertThat(createdAudits).hasSize(2);
			assertThat(removedAudits).hasSize(1);
		}
		finally {
			listener.stop();
		}
	}

	@Test
	void alertLifecycleTransitionsRespectRealmIsolationAndEmitAuditLogs() {
		Instant now = Instant.now();
		SecurityAlert alert = this.alertRepository.insert(new SecurityAlert(
				null, this.realmA.id(), "IP_THROTTLE_BLOCK", SecurityAlertSeverity.HIGH, SecurityAlertStatus.OPEN,
				"Credential stuffing", "10 distinct usernames", null, "198.51.100.55", "spa", "{\"n\":10}", 3L, now, now, null, null, null, null));

		// Cross-realm acknowledge/resolve must return empty
		assertThat(this.alertService.acknowledgeAlert(this.realmB.id(), alert.id(), "admin")).isEmpty();
		assertThat(this.alertService.resolveAlert(this.realmB.id(), alert.id(), "admin")).isEmpty();

		SecurityAlert acked = this.alertService.acknowledgeAlert(this.realmA.id(), alert.id(), "admin").orElseThrow();
		assertThat(acked.status()).isEqualTo(SecurityAlertStatus.ACKNOWLEDGED);
		assertThat(acked.acknowledgedBy()).isEqualTo("admin");
		assertThat(acked.acknowledgedAt()).isNotNull();

		// Idempotent re-acknowledge should not duplicate audit entry
		this.alertService.acknowledgeAlert(this.realmA.id(), alert.id(), "admin");
		assertThat(this.auditLogService.findPageByRealm(
				this.realmA.id(), AuditAction.SECURITY_ALERT_ACKNOWLEDGED.name(), 0, 10).items()).hasSize(1);

		SecurityAlert resolved = this.alertService.resolveAlert(this.realmA.id(), alert.id(), "admin").orElseThrow();
		assertThat(resolved.status()).isEqualTo(SecurityAlertStatus.RESOLVED);
		assertThat(resolved.resolvedBy()).isEqualTo("admin");
		assertThat(resolved.resolvedAt()).isNotNull();

		assertThat(this.auditLogService.findPageByRealm(
				this.realmA.id(), AuditAction.SECURITY_ALERT_RESOLVED.name(), 0, 10).items()).hasSize(1);

		SecurityAlertPage openOnly = this.alertService.findPageByRealm(
				this.realmA.id(), SecurityAlertStatus.OPEN, null, null, null, 0, 25);
		assertThat(openOnly.totalItems()).isZero();
		SecurityAlertPage searchHit = this.alertService.findPageByRealm(
				this.realmA.id(), SecurityAlertStatus.RESOLVED, SecurityAlertSeverity.HIGH, "IP_THROTTLE_BLOCK", "198.51.100.55", 0, 25);
		assertThat(searchHit.totalItems()).isEqualTo(1L);
	}

	@Test
	void allFourSecurityCenterPagesRenderStrictCspWithoutInlineScriptsOrHandlersAndEscapeMetadata() throws Exception {
		Instant now = Instant.now();
		SecurityAlert xssAlert = this.alertRepository.insert(new SecurityAlert(
				null, this.realmA.id(), "IP_THROTTLE_BLOCK", SecurityAlertSeverity.HIGH, SecurityAlertStatus.OPEN,
				"Suspicious <script>alert(1)</script>",
				"Attempt from 198.51.100.77",
				"alice",
				"198.51.100.77",
				"spa",
				"{\"payload\":\"<script>alert('xss')</script>\"}",
				2L, now, now, null, null, null, null));
		this.ipBlockService.createManualBlock(this.realmA.id(), "203.0.113.7", "Manual test", now.plus(Duration.ofDays(1)), "admin");

		Cookie adminSession = loginAsMasterAdmin();
		String base = "/admin/realms/" + this.realmA.name() + "/security-center";

		// Convenience redirects
		mockMvc.perform(get("/admin/security-center").cookie(adminSession))
				.andExpect(status().is3xxRedirection());
		mockMvc.perform(get("/admin/security-center/blocked-ips").cookie(adminSession))
				.andExpect(status().is3xxRedirection());

		for (String url : List.of(
				base,
				base + "/threat-monitoring",
				base + "/blocked-ips",
				base + "/alert-history")) {
			MvcResult result = mockMvc.perform(get(url).cookie(adminSession))
					.andExpect(status().isOk())
					.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self';")))
					.andExpect(header().string("Content-Security-Policy", not(containsString("unsafe-inline' ;"))))
					.andExpect(content().string(containsString("Security Center")))
					.andReturn();
			String html = result.getResponse().getContentAsString();
			assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find()).as("Inline <script> found on %s", url).isFalse();
			assertThat(INLINE_HANDLER_PATTERN.matcher(html).find()).as("Inline on*= handler found on %s", url).isFalse();
		}

		// Alert metadata XSS payload is properly HTML-escaped
		MvcResult alertsResult = mockMvc.perform(get(base + "/alert-history").cookie(adminSession))
				.andExpect(status().isOk())
				.andReturn();
		String alertsHtml = alertsResult.getResponse().getContentAsString();
		assertThat(alertsHtml).doesNotContain("<script>alert(1)</script>");
		assertThat(alertsHtml).doesNotContain("<script>alert('xss')</script>");
		assertThat(alertsHtml).contains("&lt;script&gt;alert");
		assertThat(alertsHtml).contains(">Acknowledged</option>");
		assertThat(alertsHtml).contains(">Resolved</option>");
		assertThat(alertsHtml).doesNotContain("Alert marked as acknowledged.");
		assertThat(alertsHtml).doesNotContain("Alert marked as resolved.");

		// Web POST invalid IP returns 422 and reopens dialog via data-auto-open-dialog
		mockMvc.perform(post(base + "/blocked-ips")
						.cookie(adminSession)
						.with(csrf())
						.param("ipAddress", "not-an-ip")
						.param("duration", "24h"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("data-auto-open-dialog=\"true\"")));

		// Web POST valid block, then unblock
		mockMvc.perform(post(base + "/blocked-ips")
						.cookie(adminSession)
						.with(csrf())
						.param("ipAddress", "192.0.2.44")
						.param("duration", "7d")
						.param("reason", "Scanner"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl(base + "/blocked-ips?source=ALL&activeOnly=true&page=0&size=25"));

		// Cross-realm alert acknowledge via web returns 404
		mockMvc.perform(post("/admin/realms/" + this.realmB.name() + "/security-center/alert-history/" + xssAlert.id() + "/acknowledge")
						.cookie(adminSession)
						.with(csrf()))
				.andExpect(status().isNotFound());
	}

	@Test
	void clientKeyResolverReadsDirectParamAndSavedRequestWithoutCreatingSession() {
		MockHttpServletRequest noSessionReq = new MockHttpServletRequest("POST", "/realms/acme/login");
		assertThat(ClientKeyResolver.resolveFromRequest(noSessionReq)).isEmpty();
		assertThat(noSessionReq.getSession(false)).isNull();

		MockHttpServletRequest directParamReq = new MockHttpServletRequest("POST", "/realms/acme/login");
		directParamReq.setParameter("client_id", "my-spa");
		// Without an allowlist validator, raw query parameters are rejected to prevent cardinality bloat.
		assertThat(ClientKeyResolver.resolveFromRequest(directParamReq)).isEmpty();
		// With a validator, known clients pass and unknown clients are rejected.
		assertThat(ClientKeyResolver.resolveFromRequest(directParamReq, "my-spa"::equals)).isEqualTo("my-spa");
		assertThat(ClientKeyResolver.resolveFromRequest(directParamReq, "other-client"::equals)).isEmpty();

		MockHttpServletRequest savedReqHost = new MockHttpServletRequest("POST", "/realms/acme/login");
		MockHttpSession session = new MockHttpSession();
		SavedRequest savedRequest = mock(SavedRequest.class);
		when(savedRequest.getParameterValues("client_id")).thenReturn(new String[] { "portal-oidc" });
		session.setAttribute("SPRING_SECURITY_SAVED_REQUEST", savedRequest);
		savedReqHost.setSession(session);
		assertThat(ClientKeyResolver.resolveFromRequest(savedReqHost)).isEqualTo("portal-oidc");
	}

	private void insertBucket(UUID realmId, Instant bucketHour, SecurityEventType type, String clientKey, String connectionKey, long count) {
		this.jdbcClient.sql("""
				INSERT INTO security_metric_buckets (realm_id, bucket_hour, event_type, client_key, connection_key, event_count)
				VALUES (:realmId, :bucketHour, :eventType, :clientKey, :connectionKey, :count)
				""")
				.param("realmId", realmId)
				.param("bucketHour", Timestamp.from(bucketHour))
				.param("eventType", type.name())
				.param("clientKey", clientKey)
				.param("connectionKey", connectionKey)
				.param("count", count)
				.update();
	}

	private Cookie loginAsMasterAdmin() throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", "admin")
						.param("password", ADMIN_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

}
