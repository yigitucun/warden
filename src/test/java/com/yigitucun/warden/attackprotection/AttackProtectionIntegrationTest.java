package com.yigitucun.warden.attackprotection;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.attackprotection.domain.HibpAction;
import com.yigitucun.warden.attackprotection.domain.HibpMode;
import com.yigitucun.warden.attackprotection.domain.IpBlockSource;
import com.yigitucun.warden.attackprotection.domain.IpThrottleMode;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.SecurityAlert;
import com.yigitucun.warden.attackprotection.domain.SecurityAlertSeverity;
import com.yigitucun.warden.attackprotection.domain.SecurityAlertStatus;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.domain.SecurityIpBlock;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.attackprotection.domain.TurnstilePolicy;
import com.yigitucun.warden.attackprotection.infrastructure.RealmAttackProtectionRepository;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityAlertRepository;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityIpBlockRepository;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityMetricBucketRepository;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.cache.infrastructure.PgCacheInvalidationListener;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.retention.application.DataRetentionResult;
import com.yigitucun.warden.retention.application.DataRetentionService;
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
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class AttackProtectionIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "Admin-Correct-Password-123!";
	private static final String USER_PASSWORD = "correct-horse-battery-staple";
	private static final String TURNSTILE_SITE_KEY = "0x4AAAAAAA-integration-site";
	private static final String TURNSTILE_SECRET_KEY = "0x4AAAAAAA-integration-secret-DO-NOT-LEAK";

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
	private AuditLogService auditLogService;

	@Autowired
	private AttackProtectionSettingsService settingsService;

	@Autowired
	private AttackProtectionPolicyService policyService;

	@Autowired
	private RealmAttackProtectionRepository attackProtectionRepository;

	@Autowired
	private SecurityIpBlockRepository ipBlockRepository;

	@Autowired
	private SecurityAlertRepository alertRepository;

	@Autowired
	private SecurityMetricBucketRepository metricBucketRepository;

	@Autowired
	private SecurityEventRecorder securityEventRecorder;

	@Autowired
	private KeyEncryptionService keyEncryptionService;

	@Autowired
	private DataRetentionService dataRetentionService;

	@Autowired
	private JdbcConnectionDetails connectionDetails;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private User alice;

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

		this.acmeRealm = this.realmService.create("ap-acme-" + UUID.randomUUID().toString().substring(0, 6), "Acme AP");
		this.realmService.updateSelfServiceSettings(this.acmeRealm.id(), true, false, true);
		this.alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		this.credentialService.setPassword(this.acmeRealm.id(), this.alice.id(), USER_PASSWORD);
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
	void v29DefaultsAndBackfillColumnsExistForRealms() {
		RealmAttackProtection master = this.attackProtectionRepository.findByRealmId(this.masterRealm.id()).orElseThrow();
		RealmAttackProtection acme = this.attackProtectionRepository.findByRealmId(this.acmeRealm.id()).orElseThrow();

		assertThat(master.ipThrottleMode()).isEqualTo(IpThrottleMode.ACTIVE);
		assertThat(master.ipThrottleUseCustom()).isFalse();
		assertThat(master.bruteForceUseCustom()).isFalse();
		assertThat(master.hibpEnabled()).isFalse();
		assertThat(master.hibpAction()).isEqualTo(HibpAction.WARN);
		assertThat(master.hibpProtectSignup()).isTrue();
		assertThat(master.hibpProtectPasswordReset()).isTrue();
		assertThat(master.hibpProtectPasswordChange()).isTrue();
		assertThat(master.turnstileLoginPolicy()).isEqualTo(TurnstilePolicy.NEVER);
		assertThat(master.turnstileSignupPolicy()).isEqualTo(TurnstilePolicy.NEVER);
		assertThat(master.turnstilePasswordResetPolicy()).isEqualTo(TurnstilePolicy.NEVER);

		assertThat(acme.ipThrottleMode()).isEqualTo(IpThrottleMode.ACTIVE);
		assertThat(acme.ipThrottleAllowlist()).isEmpty();
		assertThat(acme.bruteForceAllowlist()).isEmpty();
		assertThat(acme.turnstileIpAllowlist()).isEmpty();

		// Verify V29 backfill expression semantics directly on a row with legacy V28 values
		this.jdbcClient.sql("""
				UPDATE realm_attack_protection
				SET turnstile_enabled = TRUE,
				    turnstile_mode = 'ALWAYS',
				    turnstile_protect_login = TRUE,
				    turnstile_protect_signup = FALSE,
				    turnstile_protect_password_reset = TRUE,
				    hibp_mode = 'BLOCK',
				    ip_max_failed_attempts = 42,
				    max_failed_attempts = 7
				WHERE realm_id = :realmId
				""").param("realmId", this.acmeRealm.id()).update();

		this.jdbcClient.sql("""
				UPDATE realm_attack_protection
				SET ip_throttle_use_custom = (ip_distinct_usernames_threshold <> 10 OR ip_max_failed_attempts <> 20
				        OR ip_throttle_window_seconds <> 600 OR ip_block_duration_seconds <> 900),
				    brute_force_use_custom = (max_failed_attempts <> 5 OR failure_window_seconds <> 900 OR lockout_duration_seconds <> 900),
				    turnstile_login_policy = CASE WHEN turnstile_enabled AND turnstile_protect_login THEN turnstile_mode ELSE 'NEVER' END,
				    turnstile_signup_policy = CASE WHEN turnstile_enabled AND turnstile_protect_signup THEN turnstile_mode ELSE 'NEVER' END,
				    turnstile_password_reset_policy = CASE WHEN turnstile_enabled AND turnstile_protect_password_reset THEN turnstile_mode ELSE 'NEVER' END,
				    hibp_enabled = (hibp_mode <> 'OFF'),
				    hibp_action = CASE WHEN hibp_mode = 'BLOCK' THEN 'BLOCK' ELSE 'WARN' END
				WHERE realm_id = :realmId
				""").param("realmId", this.acmeRealm.id()).update();

		RealmAttackProtection backfilled = this.attackProtectionRepository.findByRealmId(this.acmeRealm.id()).orElseThrow();
		assertThat(backfilled.ipThrottleUseCustom()).isTrue();
		assertThat(backfilled.bruteForceUseCustom()).isTrue();
		assertThat(backfilled.turnstileLoginPolicy()).isEqualTo(TurnstilePolicy.ALWAYS);
		assertThat(backfilled.turnstileSignupPolicy()).isEqualTo(TurnstilePolicy.NEVER);
		assertThat(backfilled.turnstilePasswordResetPolicy()).isEqualTo(TurnstilePolicy.ALWAYS);
		assertThat(backfilled.hibpEnabled()).isTrue();
		assertThat(backfilled.hibpAction()).isEqualTo(HibpAction.BLOCK);
	}

	@Test
	void activeIpThrottlingBlocksAttackerButNeverBlocksAdminOrActuator() throws Exception {
		this.settingsService.updateIpThrottling(
				this.acmeRealm.id(), true, IpThrottleMode.ACTIVE, true, 3, 10, 600, 900, "");
		String attackerIp = "198.51.100.42";

		for (int i = 1; i <= 3; i++) {
			mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login")
							.with(csrf())
							.with(req -> {
								req.setRemoteAddr(attackerIp);
								return req;
							})
							.param("username", "victim-" + i)
							.param("password", "wrong-pass"))
					.andExpect(status().is3xxRedirection());
		}

		List<SecurityIpBlock> blocks = this.ipBlockRepository.findByRealm(this.acmeRealm.id());
		assertThat(blocks).hasSize(1);
		assertThat(blocks.getFirst().ipAddress()).isEqualTo(attackerIp);
		assertThat(blocks.getFirst().source()).isEqualTo(IpBlockSource.AUTO);

		List<SecurityAlert> alerts = this.alertRepository.findByRealm(this.acmeRealm.id());
		assertThat(alerts).anySatisfy(alert -> {
			assertThat(alert.alertType()).isEqualTo(SecurityEventType.IP_THROTTLE_BLOCK.name());
			assertThat(alert.severity()).isEqualTo(SecurityAlertSeverity.HIGH);
			assertThat(alert.status()).isEqualTo(SecurityAlertStatus.OPEN);
			assertThat(alert.sourceIp()).isEqualTo(attackerIp);
			assertThat(alert.metadataJson()).contains("\"enforcementMode\":\"ACTIVE\"");
		});

		assertThat(this.metricBucketRepository.sumCountByRealmAndType(
				this.acmeRealm.id(), SecurityEventType.IP_THROTTLE_BLOCK)).isGreaterThanOrEqualTo(1L);

		// Auth endpoint from blocked IP returns 429
		mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login")
						.with(csrf())
						.with(req -> {
							req.setRemoteAddr(attackerIp);
							return req;
						})
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().exists("Retry-After"));

		// Browser HTML request from blocked IP renders realm-branded 429 linking back to realm login, never /admin
		mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login")
						.with(csrf())
						.accept(MediaType.TEXT_HTML)
						.with(req -> {
							req.setRemoteAddr(attackerIp);
							return req;
						})
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().exists("Retry-After"))
				.andExpect(content().contentTypeCompatibleWith(MediaType.TEXT_HTML))
				.andExpect(content().string(containsString("href=\"/realms/" + this.acmeRealm.name() + "/login\"")))
				.andExpect(content().string(containsString("/realms/" + this.acmeRealm.name() + "/branding/theme.css")))
				.andExpect(content().string(containsString("wb-auth-page")))
				.andExpect(content().string(not(containsString("href=\"/admin\""))));

		// Even with an active block in master realm, /admin/** and /actuator/health are never blocked
		this.ipBlockRepository.upsert(new SecurityIpBlock(
				null, this.masterRealm.id(), attackerIp, "test", "IP_THROTTLE_BLOCK",
				IpBlockSource.MANUAL, Instant.now().plusSeconds(900), "admin", Instant.now()
		));
		Cookie adminSession = loginAsMasterAdmin();
		mockMvc.perform(get("/admin/realms/" + this.acmeRealm.name() + "/attack-protection")
						.cookie(adminSession)
						.with(req -> {
							req.setRemoteAddr(attackerIp);
							return req;
						}))
				.andExpect(status().isOk());
		mockMvc.perform(get("/actuator/health")
						.with(req -> {
							req.setRemoteAddr(attackerIp);
							return req;
						}))
				.andExpect(status().isOk());
	}

	@Test
	void monitoringModeRecordsAlertAndMetricWithoutCreatingIpBlockOr429() throws Exception {
		this.settingsService.updateIpThrottling(
				this.acmeRealm.id(), true, IpThrottleMode.MONITORING, true, 3, 10, 600, 900, "");
		String sourceIp = "198.51.100.77";

		for (int i = 1; i <= 3; i++) {
			mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login")
							.with(csrf())
							.with(req -> {
								req.setRemoteAddr(sourceIp);
								return req;
							})
							.param("username", "victim-" + i)
							.param("password", "wrong-pass"))
					.andExpect(status().is3xxRedirection());
		}

		// No blocking row created in security_ip_blocks
		assertThat(this.ipBlockRepository.findByRealm(this.acmeRealm.id())).isEmpty();

		// Alert & metric ARE recorded with enforcementMode=MONITORING
		List<SecurityAlert> alerts = this.alertRepository.findByRealm(this.acmeRealm.id());
		assertThat(alerts).anySatisfy(alert -> {
			assertThat(alert.alertType()).isEqualTo(SecurityEventType.IP_THROTTLE_BLOCK.name());
			assertThat(alert.status()).isEqualTo(SecurityAlertStatus.OPEN);
			assertThat(alert.sourceIp()).isEqualTo(sourceIp);
			assertThat(alert.metadataJson()).contains("\"enforcementMode\":\"MONITORING\"");
		});
		assertThat(this.metricBucketRepository.sumCountByRealmAndType(
				this.acmeRealm.id(), SecurityEventType.IP_THROTTLE_BLOCK)).isGreaterThanOrEqualTo(1L);

		// Legitimate login still succeeds (no 429)
		mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login")
						.with(csrf())
						.with(req -> {
							req.setRemoteAddr(sourceIp);
							return req;
						})
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated());
	}

	@Test
	void allowlistsBypassIpThrottlingBruteForceAndTurnstileIndependently() throws Exception {
		String trustedIp = "10.20.30.40";
		this.settingsService.updateIpThrottling(
				this.acmeRealm.id(), true, IpThrottleMode.ACTIVE, true, 2, 2, 600, 900, "10.20.30.0/24");
		this.settingsService.updateBruteForce(
				this.acmeRealm.id(), true, true, 2, 900, 900, "10.20.30.40");
		this.settingsService.updateTurnstile(
				this.acmeRealm.id(), true, TURNSTILE_SITE_KEY, TURNSTILE_SECRET_KEY, false,
				"10.20.30.0/24", TurnstilePolicy.ALWAYS, TurnstilePolicy.NEVER, TurnstilePolicy.NEVER, 2, true);

		// Repeated failures from allowlisted IP do not lock alice or block the IP
		for (int i = 0; i < 4; i++) {
			this.policyService.recordLoginFailure(this.acmeRealm.id(), "alice", trustedIp, "JUnit", true);
		}
		assertThat(this.ipBlockRepository.findByRealm(this.acmeRealm.id())).isEmpty();
		User aliceAfter = this.userService.getById(this.acmeRealm.id(), this.alice.id());
		assertThat(aliceAfter.isLocked(Instant.now())).isFalse();

		// Turnstile is bypassed for allowlisted IP AND CSP stays strict 'self'
		mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login")
						.with(req -> {
							req.setRemoteAddr(trustedIp);
							return req;
						}))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self';")))
				.andExpect(header().string("Content-Security-Policy", not(containsString("challenges.cloudflare.com"))))
				.andExpect(content().string(not(containsString("cf-turnstile"))));

		// Non-allowlisted IP still requires Turnstile on login and opens CSP
		String untrustedIp = "203.0.113.55";
		mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login")
						.with(req -> {
							req.setRemoteAddr(untrustedIp);
							return req;
						}))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy",
						containsString("script-src 'self' https://challenges.cloudflare.com")))
				.andExpect(content().string(containsString("cf-turnstile")));

		// Signup policy is NEVER so even untrusted IP gets strict CSP and no widget on /register
		mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/register")
						.with(req -> {
							req.setRemoteAddr(untrustedIp);
							return req;
						}))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self';")))
				.andExpect(content().string(not(containsString("cf-turnstile"))));
	}

	@Test
	void turnstileAfterFailuresOpensCspAndRendersWidgetOnlyAfterThreshold() throws Exception {
		this.settingsService.updateTurnstile(
				this.acmeRealm.id(), true, TURNSTILE_SITE_KEY, TURNSTILE_SECRET_KEY, false,
				"", TurnstilePolicy.AFTER_FAILURES, TurnstilePolicy.NEVER, TurnstilePolicy.NEVER, 2, true);
		String clientIp = "198.51.100.88";

		// Before threshold: strict CSP, no widget
		mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login")
						.with(req -> {
							req.setRemoteAddr(clientIp);
							return req;
						}))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self';")))
				.andExpect(content().string(not(containsString("cf-turnstile"))));

		assertThat(this.policyService.isTurnstileRequired(this.acmeRealm.id(), TurnstileFlow.LOGIN, clientIp, null)).isFalse();

		// Record 2 failures -> hits threshold
		this.policyService.recordLoginFailure(this.acmeRealm.id(), "nobody-1", clientIp, "JUnit", false);
		this.policyService.recordLoginFailure(this.acmeRealm.id(), "nobody-2", clientIp, "JUnit", false);

		assertThat(this.policyService.isTurnstileRequired(this.acmeRealm.id(), TurnstileFlow.LOGIN, clientIp, null)).isTrue();

		// After threshold: Turnstile CSP opened and widget rendered
		mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login")
						.with(req -> {
							req.setRemoteAddr(clientIp);
							return req;
						}))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy",
						containsString("script-src 'self' https://challenges.cloudflare.com")))
				.andExpect(header().string("Content-Security-Policy",
						containsString("frame-src https://challenges.cloudflare.com")))
				.andExpect(content().string(containsString("cf-turnstile")));
	}

	@Test
	void masterDetailPagesRenderCleanlyValidateAllowlistsNeverLeakSecretsAndInvalidateRemoteNode() throws Exception {
		CountDownLatch invalidatedLatch = new CountDownLatch(1);
		CacheInvalidationService nodeBInvalidation = new CacheInvalidationService(null, false);
		AttackProtectionSettingsService nodeBSettings = new AttackProtectionSettingsService(
				this.attackProtectionRepository,
				this.realmService,
				this.keyEncryptionService,
				nodeBInvalidation
		);
		CacheInvalidationService trackingInvalidation = new CacheInvalidationService(null, false);
		trackingInvalidation.register(CacheInvalidationService.CACHE_ATTACK_PROTECTION_SETTINGS, key -> {
			nodeBInvalidation.dispatch(CacheInvalidationService.CACHE_ATTACK_PROTECTION_SETTINGS + ":" + key);
			if (this.acmeRealm.id().toString().equals(key)) {
				invalidatedLatch.countDown();
			}
		});
		PgCacheInvalidationListener listener = new PgCacheInvalidationListener(
				this.connectionDetails.getJdbcUrl(),
				this.connectionDetails.getUsername(),
				this.connectionDetails.getPassword(),
				trackingInvalidation,
				true
		);

		Cookie adminSession = loginAsMasterAdmin();
		try {
			listener.start();
			assertThat(listener.awaitListening(Duration.ofSeconds(5))).isTrue();
			assertThat(nodeBSettings.getOrDefaults(this.acmeRealm.id()).turnstileEnabled()).isFalse();

			String base = "/admin/realms/" + this.acmeRealm.name() + "/attack-protection";

			// Overview page renders 4 clickable cards with status pills
			mockMvc.perform(get(base).cookie(adminSession))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("Attack Protection")))
					.andExpect(content().string(containsString(base + "/bot-detection")))
					.andExpect(content().string(containsString(base + "/ip-throttling")))
					.andExpect(content().string(containsString(base + "/brute-force")))
					.andExpect(content().string(containsString(base + "/breached-passwords")))
					.andExpect(content().string(containsString("Enabled")))
					.andExpect(content().string(containsString("Disabled")));

			// All 4 detail pages return 200
			for (String sub : List.of("/bot-detection", "/ip-throttling", "/brute-force", "/breached-passwords")) {
				mockMvc.perform(get(base + sub).cookie(adminSession))
						.andExpect(status().isOk())
						.andExpect(content().string(containsString("Back to Attack Protection")))
						.andExpect(content().string(not(containsString(TURNSTILE_SECRET_KEY))));
			}

			// Convenience redirect works
			mockMvc.perform(get("/admin/attack-protection/bot-detection").cookie(adminSession))
					.andExpect(status().is3xxRedirection())
					.andExpect(redirectedUrl(base + "/bot-detection"));

			// Invalid IP allowlist returns 422 inline error without losing form
			mockMvc.perform(post(base + "/ip-throttling")
							.cookie(adminSession)
							.with(csrf())
							.param("ipThrottleEnabled", "true")
							.param("ipThrottleMode", "MONITORING")
							.param("ipThrottleUseCustom", "false")
							.param("ipThrottleAllowlist", "not-an-ip, 10.0.0.0/33"))
					.andExpect(status().isUnprocessableContent())
					.andExpect(content().string(containsString("not-an-ip")))
					.andExpect(content().string(containsString("10.0.0.0/33")));

			// Valid Bot Detection save encrypts secret, writes safe audit log, and invalidates node B
			mockMvc.perform(post(base + "/bot-detection")
							.cookie(adminSession)
							.with(csrf())
							.param("turnstileEnabled", "true")
							.param("turnstileSiteKey", TURNSTILE_SITE_KEY)
							.param("turnstileSecretKey", TURNSTILE_SECRET_KEY)
							.param("turnstileIpAllowlist", "127.0.0.1, 10.0.0.0/8")
							.param("turnstileLoginPolicy", "ALWAYS")
							.param("turnstileSignupPolicy", "AFTER_FAILURES")
							.param("turnstilePasswordResetPolicy", "NEVER")
							.param("turnstileFailureThreshold", "4")
							.param("turnstileFailOpen", "true"))
					.andExpect(status().is3xxRedirection())
					.andExpect(redirectedUrl(base + "/bot-detection"));

			assertThat(invalidatedLatch.await(5, TimeUnit.SECONDS)).isTrue();
			RealmAttackProtection remoteUpdated = nodeBSettings.getOrDefaults(this.acmeRealm.id());
			assertThat(remoteUpdated.turnstileEnabled()).isTrue();
			assertThat(remoteUpdated.turnstileLoginPolicy()).isEqualTo(TurnstilePolicy.ALWAYS);
			assertThat(remoteUpdated.turnstileSignupPolicy()).isEqualTo(TurnstilePolicy.AFTER_FAILURES);
			assertThat(remoteUpdated.turnstilePasswordResetPolicy()).isEqualTo(TurnstilePolicy.NEVER);
			assertThat(remoteUpdated.turnstileFailureThreshold()).isEqualTo(4);
			assertThat(remoteUpdated.turnstileSecretKeyEncrypted()).isNotEqualTo(TURNSTILE_SECRET_KEY);
			assertThat(nodeBSettings.getAllowLists(this.acmeRealm.id()).turnstile().matches("10.1.2.3")).isTrue();

			mockMvc.perform(get(base + "/bot-detection").cookie(adminSession))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("Configured")))
					.andExpect(content().string(not(containsString(TURNSTILE_SECRET_KEY))));

			List<AuditLog> audits = this.auditLogService.findPageByRealm(
					this.acmeRealm.id(), AuditAction.ATTACK_PROTECTION_UPDATED.name(), 0, 10).items();
			assertThat(audits).hasSize(1);
			assertThat(audits.getFirst().details()).doesNotContain(TURNSTILE_SECRET_KEY);
			assertThat(audits.getFirst().details()).contains("secretConfigured=true");

			// HIBP save with action=BLOCK & custom flow toggles, then disable preserving action & flow toggles
			mockMvc.perform(post(base + "/breached-passwords")
							.cookie(adminSession)
							.with(csrf())
							.param("hibpEnabled", "true")
							.param("hibpAction", "BLOCK")
							.param("hibpProtectSignup", "true")
							.param("hibpProtectPasswordReset", "false")
							.param("hibpProtectPasswordChange", "true")
							.param("hibpTimeoutMs", "2500")
							.param("hibpFailOpen", "true"))
					.andExpect(status().is3xxRedirection())
					.andExpect(redirectedUrl(base + "/breached-passwords"));
			RealmAttackProtection hibpEnabledCfg = this.settingsService.getOrDefaults(this.acmeRealm.id());
			assertThat(hibpEnabledCfg.hibpEnabled()).isTrue();
			assertThat(hibpEnabledCfg.hibpAction()).isEqualTo(HibpAction.BLOCK);
			assertThat(hibpEnabledCfg.hibpMode()).isEqualTo(HibpMode.BLOCK);
			assertThat(hibpEnabledCfg.hibpProtectPasswordReset()).isFalse();

			mockMvc.perform(post(base + "/breached-passwords")
							.cookie(adminSession)
							.with(csrf())
							.param("hibpEnabled", "false")
							.param("hibpAction", "BLOCK")
							.param("hibpProtectSignup", "true")
							.param("hibpProtectPasswordReset", "false")
							.param("hibpProtectPasswordChange", "true")
							.param("hibpTimeoutMs", "2500")
							.param("hibpFailOpen", "true"))
					.andExpect(status().is3xxRedirection());
			RealmAttackProtection hibpDisabledCfg = this.settingsService.getOrDefaults(this.acmeRealm.id());
			assertThat(hibpDisabledCfg.hibpEnabled()).isFalse();
			assertThat(hibpDisabledCfg.hibpAction()).isEqualTo(HibpAction.BLOCK);
			assertThat(hibpDisabledCfg.hibpMode()).isEqualTo(HibpMode.OFF);
			assertThat(hibpDisabledCfg.hibpProtectSignup()).isTrue();
			assertThat(hibpDisabledCfg.hibpProtectPasswordReset()).isFalse();
			assertThat(hibpDisabledCfg.hibpProtectPasswordChange()).isTrue();

			// Admin page retains strict 'self' CSP
			mockMvc.perform(get("/admin").cookie(adminSession))
					.andExpect(status().isOk())
					.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self';")))
					.andExpect(header().string("Content-Security-Policy", not(containsString("challenges.cloudflare.com"))));
		}
		finally {
			listener.stop();
		}
	}

	@Test
	void dataRetentionPurgesExpiredBlocksOldBucketsAndOldResolvedAlerts() {
		Instant now = Instant.now();
		Instant expired = now.minus(Duration.ofHours(2));
		Instant future = now.plus(Duration.ofHours(2));
		Instant old120d = now.minus(Duration.ofDays(120));

		UUID expiredBlockId = UUID.randomUUID();
		UUID activeBlockId = UUID.randomUUID();
		UUID manualPermanentId = UUID.randomUUID();
		this.jdbcClient.sql("""
				INSERT INTO security_ip_blocks (id, realm_id, ip_address, source, expires_at, created_at)
				VALUES (:id, :realmId, :ip, :source, :expiresAt, :createdAt)
				""")
				.param("id", expiredBlockId).param("realmId", this.acmeRealm.id())
				.param("ip", "192.0.2.10").param("source", "AUTO")
				.param("expiresAt", Timestamp.from(expired)).param("createdAt", Timestamp.from(expired)).update();
		this.jdbcClient.sql("""
				INSERT INTO security_ip_blocks (id, realm_id, ip_address, source, expires_at, created_at)
				VALUES (:id, :realmId, :ip, :source, :expiresAt, :createdAt)
				""")
				.param("id", activeBlockId).param("realmId", this.acmeRealm.id())
				.param("ip", "192.0.2.11").param("source", "AUTO")
				.param("expiresAt", Timestamp.from(future)).param("createdAt", Timestamp.from(now)).update();
		this.jdbcClient.sql("""
				INSERT INTO security_ip_blocks (id, realm_id, ip_address, source, expires_at, created_at)
				VALUES (:id, :realmId, :ip, :source, NULL, :createdAt)
				""")
				.param("id", manualPermanentId).param("realmId", this.acmeRealm.id())
				.param("ip", "192.0.2.12").param("source", "MANUAL")
				.param("createdAt", Timestamp.from(old120d)).update();

		this.jdbcClient.sql("""
				INSERT INTO security_metric_buckets (realm_id, bucket_hour, event_type, client_key, connection_key, event_count)
				VALUES (:realmId, date_trunc('hour', CAST(:ts AS timestamptz) AT TIME ZONE 'UTC') AT TIME ZONE 'UTC',
				        'LOGIN_FAILURE', '', 'local', 5)
				""")
				.param("realmId", this.acmeRealm.id()).param("ts", Timestamp.from(old120d)).update();
		this.securityEventRecorder.recordEvent(this.acmeRealm.id(), SecurityEventType.LOGIN_SUCCESS, "", "local");

		UUID oldResolvedAlertId = UUID.randomUUID();
		UUID openAlertId = UUID.randomUUID();
		this.jdbcClient.sql("""
				INSERT INTO security_alerts (id, realm_id, alert_type, severity, status, title, first_seen_at, last_seen_at, resolved_at)
				VALUES (:id, :realmId, 'IP_THROTTLE_BLOCK', 'HIGH', 'RESOLVED', 'Old Alert', :ts, :ts, :ts)
				""")
				.param("id", oldResolvedAlertId).param("realmId", this.acmeRealm.id())
				.param("ts", Timestamp.from(old120d)).update();
		this.jdbcClient.sql("""
				INSERT INTO security_alerts (id, realm_id, alert_type, severity, status, title, first_seen_at, last_seen_at)
				VALUES (:id, :realmId, 'IP_THROTTLE_BLOCK', 'HIGH', 'OPEN', 'Open Alert', :ts, :ts)
				""")
				.param("id", openAlertId).param("realmId", this.acmeRealm.id())
				.param("ts", Timestamp.from(old120d)).update();

		DataRetentionResult result = this.dataRetentionService.runCleanup();

		assertThat(result.lockAcquired()).isTrue();
		assertThat(result.securityIpBlocksDeleted()).isGreaterThanOrEqualTo(1);
		assertThat(result.securityMetricBucketsDeleted()).isGreaterThanOrEqualTo(1);
		assertThat(result.securityAlertsDeleted()).isGreaterThanOrEqualTo(1);

		assertThat(exists("security_ip_blocks", expiredBlockId)).isFalse();
		assertThat(exists("security_ip_blocks", activeBlockId)).isTrue();
		assertThat(exists("security_ip_blocks", manualPermanentId)).isTrue();

		assertThat(exists("security_alerts", oldResolvedAlertId)).isFalse();
		assertThat(exists("security_alerts", openAlertId)).isTrue();

		assertThat(this.metricBucketRepository.sumCountByRealmAndType(
				this.acmeRealm.id(), SecurityEventType.LOGIN_FAILURE)).isZero();
		assertThat(this.metricBucketRepository.sumCountByRealmAndType(
				this.acmeRealm.id(), SecurityEventType.LOGIN_SUCCESS)).isEqualTo(1L);
	}

	private boolean exists(String table, UUID id) {
		Integer count = this.jdbcClient.sql("SELECT COUNT(*) FROM " + table + " WHERE id = :id")
				.param("id", id)
				.query(Integer.class)
				.single();
		return count != null && count > 0;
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
