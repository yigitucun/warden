package com.yigitucun.warden.email;

import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.application.BreachedPasswordService;
import com.yigitucun.warden.attackprotection.domain.HibpAction;
import com.yigitucun.warden.attackprotection.domain.HibpFlow;
import com.yigitucun.warden.attackprotection.application.ClientKeyResolver;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.cache.infrastructure.PgCacheInvalidationListener;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailRecipient;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.DefaultEmailTemplates;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.email.domain.RealmEmailTemplate;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.registration.application.RegistrationService;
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
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class EmailTemplateIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "Admin-Correct-Password-123!";
	private static final Pattern INLINE_SCRIPT_PATTERN = Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_HANDLER_PATTERN = Pattern.compile("\\s+on[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);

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
	private RealmSmtpService realmSmtpService;

	@Autowired
	private EmailTemplateService emailTemplateService;

	@Autowired
	private AttackProtectionSettingsService attackProtectionSettingsService;

	@Autowired
	private AttackProtectionPolicyService attackProtectionPolicyService;

	@Autowired
	private RegistrationService registrationService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private CacheInvalidationService cacheInvalidationService;

	@Autowired
	private JdbcConnectionDetails connectionDetails;

	@Autowired
	private JdbcClient jdbcClient;

	@MockitoBean
	private EmailSender emailSender;

	private Realm masterRealm;
	private Realm realmA;
	private Realm realmB;

	@BeforeEach
	void setUp() {
		reset(this.emailSender);
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = this.roleService.getOrCreate(this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User adminUser = this.userService.findByUsername(this.masterRealm.id(), "admin")
				.orElseGet(() -> this.userService.create(this.masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		this.userService.unlock(this.masterRealm.id(), adminUser.id());
		this.credentialService.setPassword(this.masterRealm.id(), adminUser.id(), ADMIN_PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), adminUser.id(), adminRole.id());

		this.realmA = this.realmService.create("et-alpha", "Alpha Realm");
		this.realmB = this.realmService.create("et-beta", "Beta Realm");
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM security_alerts").update();
		this.jdbcClient.sql("DELETE FROM security_metric_buckets").update();
		this.jdbcClient.sql("DELETE FROM security_ip_blocks").update();
		this.jdbcClient.sql("DELETE FROM realm_smtp_settings").update();
		this.jdbcClient.sql("DELETE FROM user_action_tokens").update();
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
		this.emailTemplateService.clearCache();
	}

	@Test
	void realmCreatedEventSeedsAllFiveDefaultTemplatesAndPagesRenderWithoutInlineJs() throws Exception {
		List<RealmEmailTemplate> alphaTemplates = this.emailTemplateService.listByRealm(this.realmA.id());
		assertThat(alphaTemplates).hasSize(EmailTemplateKey.values().length);
		assertThat(alphaTemplates)
				.extracting(RealmEmailTemplate::templateKey)
				.containsExactly(EmailTemplateKey.values());
		assertThat(this.emailTemplateService.getOrDefault(this.realmA.id(), EmailTemplateKey.VERIFICATION_EMAIL).enabled())
				.isTrue();
		assertThat(this.emailTemplateService.getOrDefault(this.realmA.id(), EmailTemplateKey.PASSWORD_RESET).enabled())
				.isTrue();
		assertThat(this.emailTemplateService.getOrDefault(this.realmA.id(), EmailTemplateKey.WELCOME_EMAIL).enabled())
				.isFalse();
		assertThat(this.emailTemplateService.getOrDefault(this.realmA.id(), EmailTemplateKey.BLOCKED_ACCOUNT).enabled())
				.isFalse();
		assertThat(this.emailTemplateService.getOrDefault(this.realmA.id(), EmailTemplateKey.PASSWORD_BREACH_ALERT).enabled())
				.isFalse();

		Cookie adminSession = loginMasterAdmin();

		this.mockMvc.perform(get("/admin/email-templates").cookie(adminSession))
				.andExpect(status().is3xxRedirection());

		MvcResult listResult = this.mockMvc.perform(get("/admin/realms/et-alpha/email-templates").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("hx-boost=\"true\"")))
				.andExpect(content().string(containsString("SMTP is not enabled")))
				.andExpect(content().string(containsString("Verification Email")))
				.andExpect(content().string(containsString("Password Reset")))
				.andExpect(content().string(containsString("Welcome Email")))
				.andExpect(content().string(containsString("Blocked Account Alert")))
				.andExpect(content().string(containsString("Password Breach Alert")))
				.andReturn();
		String listHtml = listResult.getResponse().getContentAsString();
		assertNoInlineScriptOrHandlers(listHtml);
		assertMainContentInheritsHtmxBoost(listHtml);

		for (EmailTemplateKey key : EmailTemplateKey.values()) {
			MvcResult detailResult = this.mockMvc.perform(
					get("/admin/realms/et-alpha/email-templates/" + key.name()).cookie(adminSession))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("hx-boost=\"true\"")))
					.andExpect(content().string(containsString("sandbox=\"\"")))
					.andExpect(content().string(containsString("data-email-preview-frame")))
					.andExpect(content().string(containsString("data-email-preview-source")))
					.andReturn();
			String detailHtml = detailResult.getResponse().getContentAsString();
			assertNoInlineScriptOrHandlers(detailHtml);
			assertMainContentInheritsHtmxBoost(detailHtml);
			if (key == EmailTemplateKey.VERIFICATION_EMAIL) {
				assertThat(detailHtml).contains("Verify your email address");
				assertThat(detailHtml).contains("Display Name &lt;email&gt;.");
			}
		}

		// Email provider cards render on the unified Email -> Provider tab
		MvcResult smtpResult = this.mockMvc.perform(get("/admin/realms/et-alpha/email").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("value=\"RESEND\"")))
				.andExpect(content().string(containsString("value=\"SENDGRID\"")))
				.andExpect(content().string(containsString("value=\"MAILGUN\"")))
				.andExpect(content().string(containsString("value=\"AMAZON_SES\"")))
				.andExpect(content().string(containsString("value=\"SMTP\"")))
				.andReturn();
		assertNoInlineScriptOrHandlers(smtpResult.getResponse().getContentAsString());
	}

	@Test
	void saveResetAuditRealmIsolationAndListenNotifyCacheInvalidation() throws Exception {
		this.clientService.create(this.realmA.id(), "alpha-web", new OAuth2ClientSettings(
				"Alpha Web",
				List.of(OAuth2ClientService.AUTH_METHOD_NONE),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
				List.of("https://alpha.example.test/callback"),
				List.of(),
				List.of("openid"),
				true,
				false,
				false,
				300,
				3600
		));
		this.clientService.create(this.realmB.id(), "beta-web", new OAuth2ClientSettings(
				"Beta Web",
				List.of(OAuth2ClientService.AUTH_METHOD_NONE),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
				List.of("https://beta.example.test/callback"),
				List.of(),
				List.of("openid"),
				true,
				false,
				false,
				300,
				3600
		));

		Cookie adminSession = loginMasterAdmin();

		// Cross-realm redirect origin registered only on realm B must be rejected on realm A
		this.mockMvc.perform(post("/admin/realms/et-alpha/email-templates/VERIFICATION_EMAIL")
						.cookie(adminSession)
						.with(csrf())
						.param("enabled", "true")
						.param("fromAddress", "")
						.param("subject", "Custom Alpha Subject")
						.param("bodyHtml", "<p>Hello {{ user.name }}</p>")
						.param("bodyText", "Hello {{ user.name }}")
						.param("redirectUrl", "https://beta.example.test/stolen")
						.param("urlLifetimeSeconds", "3600"))
				.andExpect(status().isUnprocessableContent());

		// Valid save persists, audits, and isolates realm B
		this.mockMvc.perform(post("/admin/realms/et-alpha/email-templates/VERIFICATION_EMAIL")
						.cookie(adminSession)
						.with(csrf())
						.param("enabled", "true")
						.param("fromAddress", "{{ realm.name }} <verify@alpha.example.test>")
						.param("subject", "Alpha Verify {{ realm.name }}")
						.param("bodyHtml", "<p>Verify: {{ url }}</p>")
						.param("bodyText", "Verify: {{ url }}")
						.param("redirectUrl", "https://alpha.example.test/verified")
						.param("urlLifetimeSeconds", "3600"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/et-alpha/email-templates/VERIFICATION_EMAIL"));

		RealmEmailTemplate alphaSaved = this.emailTemplateService.getOrDefault(
				this.realmA.id(), EmailTemplateKey.VERIFICATION_EMAIL);
		assertThat(alphaSaved.subject()).isEqualTo("Alpha Verify {{ realm.name }}");
		assertThat(alphaSaved.urlLifetimeSeconds()).isEqualTo(3600);
		assertThat(alphaSaved.redirectUrl()).isEqualTo("https://alpha.example.test/verified");

		// Realm B remains untouched factory default
		RealmEmailTemplate betaDefault = this.emailTemplateService.getOrDefault(
				this.realmB.id(), EmailTemplateKey.VERIFICATION_EMAIL);
		assertThat(betaDefault.subject())
				.isEqualTo(DefaultEmailTemplates.defaultFor(this.realmB.id(), EmailTemplateKey.VERIFICATION_EMAIL, null).subject());

		List<AuditLog> updatedLogs = this.auditLogService
				.findPageByRealm(this.realmA.id(), AuditAction.EMAIL_TEMPLATE_UPDATED.name(), 0, 10).items();
		assertThat(updatedLogs).hasSize(1);
		assertThat(updatedLogs.getFirst().targetId()).isEqualTo("VERIFICATION_EMAIL");

		// Cross-instance LISTEN/NOTIFY invalidation check
		CountDownLatch received = new CountDownLatch(1);
		CacheInvalidationService remoteCache = new CacheInvalidationService(this.jdbcClient, false);
		remoteCache.register(CacheInvalidationService.CACHE_EMAIL_TEMPLATES, key -> {
			if (key.equals(this.realmA.id() + "/VERIFICATION_EMAIL")) {
				received.countDown();
			}
		});
		PgCacheInvalidationListener listener = new PgCacheInvalidationListener(
				this.connectionDetails.getJdbcUrl(),
				this.connectionDetails.getUsername(),
				this.connectionDetails.getPassword(),
				remoteCache,
				true
		);
		listener.start();
		try {
			Thread.sleep(250);
			this.mockMvc.perform(post("/admin/realms/et-alpha/email-templates/VERIFICATION_EMAIL/reset")
							.cookie(adminSession)
							.with(csrf()))
					.andExpect(status().is3xxRedirection());
			assertThat(received.await(5, TimeUnit.SECONDS)).isTrue();
		}
		finally {
			listener.stop();
		}

		assertThat(this.emailTemplateService.getOrDefault(this.realmA.id(), EmailTemplateKey.VERIFICATION_EMAIL).subject())
				.isEqualTo(DefaultEmailTemplates.defaultFor(this.realmA.id(), EmailTemplateKey.VERIFICATION_EMAIL, null).subject());
		assertThat(this.auditLogService
				.findPageByRealm(this.realmA.id(), AuditAction.EMAIL_TEMPLATE_RESET.name(), 0, 10).items())
				.hasSize(1);
	}

	@Test
	void previewRendersSandboxedIframeAndSendTestRespectsSmtpState() throws Exception {
		Cookie adminSession = loginMasterAdmin();

		// Preview strips SSTI, safely escapes </textarea><script> breakouts, and hydrates sandbox="" iframe from hidden textarea
		MvcResult previewResult = this.mockMvc.perform(
				post("/admin/realms/et-alpha/email-templates/WELCOME_EMAIL/preview")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("fromAddress", "Team <hello@alpha.test>\r\nBcc: bad@evil.test")
						.param("subject", "Welcome {{ 7*7 }} {{ realm.name }}\r\nX-Test: 1")
						.param("bodyHtml", "<p>Hi {{ user.name }} {{ 7*7 }} ${T(java.lang.Runtime)}</p></textarea><script>alert(1)</script>")
						.param("bodyText", "Hi {{ user.name }}"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("sandbox=\"\"")))
				.andExpect(content().string(containsString("data-email-preview-frame")))
				.andExpect(content().string(containsString("data-email-preview-source")))
				.andExpect(content().string(containsString("&lt;p&gt;Hi Jane Doe ")))
				.andExpect(content().string(containsString("&lt;/textarea&gt;&lt;script&gt;alert(1)&lt;/script&gt;")))
				.andExpect(content().string(not(containsString("49"))))
				.andReturn();
		assertNoInlineScriptOrHandlers(previewResult.getResponse().getContentAsString());

		// Preview with default VERIFICATION_EMAIL HTML carries the full escaped email body
		RealmEmailTemplate verificationDefault = DefaultEmailTemplates.defaultFor(
				this.realmA.id(), EmailTemplateKey.VERIFICATION_EMAIL, null);
		MvcResult verifyPreview = this.mockMvc.perform(
				post("/admin/realms/et-alpha/email-templates/VERIFICATION_EMAIL/preview")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("fromAddress", verificationDefault.fromAddress())
						.param("subject", verificationDefault.subject())
						.param("bodyHtml", verificationDefault.bodyHtml())
						.param("bodyText", verificationDefault.bodyText())
						.param("urlLifetimeSeconds", "86400"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data-email-preview-source")))
				.andExpect(content().string(containsString("data-email-preview-frame")))
				.andExpect(content().string(containsString("Verify your email address")))
				.andReturn();
		assertNoInlineScriptOrHandlers(verifyPreview.getResponse().getContentAsString());

		// Send Test fails gracefully when SMTP is disabled
		this.mockMvc.perform(post("/admin/realms/et-alpha/email-templates/WELCOME_EMAIL/test")
						.cookie(adminSession)
						.with(csrf())
						.param("recipient", "qa@alpha.test"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("SMTP is disabled")));
		verify(this.emailSender, never()).send(any(), anyString(), anyString(), anyString(), anyString());

		// Enable SMTP and send test succeeds + emits audit event
		this.realmSmtpService.saveSettings(
				this.realmA.id(), true, "smtp.alpha.test", 587, null, null,
				"noreply@alpha.test", "Alpha", true, false);
		doNothing().when(this.emailSender).send(any(), anyString(), anyString(), anyString(), anyString());

		this.mockMvc.perform(post("/admin/realms/et-alpha/email-templates/WELCOME_EMAIL/test")
						.cookie(adminSession)
						.with(csrf())
						.param("recipient", "qa@alpha.test"))
				.andExpect(status().is3xxRedirection());

		verify(this.emailSender).send(
				eq(this.realmA.id()),
				eq("qa@alpha.test"),
				contains("[TEST]"),
				anyString(),
				anyString()
		);
		assertThat(this.auditLogService
				.findPageByRealm(this.realmA.id(), AuditAction.EMAIL_TEMPLATE_TEST_SENT.name(), 0, 10).items())
				.hasSize(1);
	}

	@Test
	void blockedAccountAndWelcomeHooksRespectEnabledFlagAndSurviveMailFailure() {
		this.realmSmtpService.saveSettings(
				this.realmA.id(), true, "smtp.alpha.test", 587, null, null,
				"noreply@alpha.test", "Alpha", true, false);
		this.attackProtectionSettingsService.updateBruteForce(
				this.realmA.id(), true, true, 2, 900, 600, "");
		this.realmA = this.realmService.updateSelfServiceSettings(this.realmA.id(), true, false, true);

		User bob = this.userService.create(this.realmA.id(), "bob", "bob@alpha.test", "Bob", "Smith");
		this.credentialService.setPassword(this.realmA.id(), bob.id(), "StrongPass123!");

		// Disabled by default -> no BLOCKED_ACCOUNT email sent on lockout
		this.attackProtectionPolicyService.recordLoginFailure(this.realmA.id(), "bob", "203.0.113.10", "JUnit", true);
		this.attackProtectionPolicyService.recordLoginFailure(this.realmA.id(), "bob", "203.0.113.10", "JUnit", true);
		verify(this.emailSender, never()).send(eq(this.realmA.id()), eq("bob@alpha.test"), anyString(), anyString(), anyString());

		// Enable BLOCKED_ACCOUNT and simulate mail sender throwing -> auth flow must NOT crash
		this.userService.unlock(this.realmA.id(), bob.id());
		RealmEmailTemplate blockedDefault = DefaultEmailTemplates.defaultFor(
				this.realmA.id(), EmailTemplateKey.BLOCKED_ACCOUNT, null);
		this.emailTemplateService.updateTemplate(
				this.realmA.id(), EmailTemplateKey.BLOCKED_ACCOUNT, true, "",
				blockedDefault.subject(), blockedDefault.bodyHtml(), blockedDefault.bodyText(), null, null);

		doThrow(new EmailDeliveryException("SMTP down"))
				.when(this.emailSender).send(eq(this.realmA.id()), eq("bob@alpha.test"), anyString(), anyString(), anyString());

		this.attackProtectionPolicyService.recordLoginFailure(this.realmA.id(), "bob", "203.0.113.11", "JUnit", true);
		boolean locked = this.attackProtectionPolicyService.recordLoginFailure(
				this.realmA.id(), "bob", "203.0.113.11", "JUnit", true);
		assertThat(locked).isTrue();
		verify(this.emailSender, timeout(3000)).send(
				eq(this.realmA.id()),
				eq("bob@alpha.test"),
				contains("temporarily locked"),
				contains("203.0.113.11"),
				anyString()
		);

		// WELCOME_EMAIL hook fires when enabled and email verification is not required
		RealmEmailTemplate welcomeDefault = DefaultEmailTemplates.defaultFor(
				this.realmA.id(), EmailTemplateKey.WELCOME_EMAIL, null);
		this.emailTemplateService.updateTemplate(
				this.realmA.id(), EmailTemplateKey.WELCOME_EMAIL, true, "",
				welcomeDefault.subject(), welcomeDefault.bodyHtml(), welcomeDefault.bodyText(), null, null);
		doNothing().when(this.emailSender).send(eq(this.realmA.id()), eq("cara@alpha.test"), anyString(), anyString(), anyString());

		this.registrationService.register(
				this.realmA, "cara", "cara@alpha.test", "Cara", "Jones",
				"StrongPass123!", "http://localhost:8080", "127.0.0.1", "JUnit");
		verify(this.emailSender, timeout(3000)).send(
				eq(this.realmA.id()),
				eq("cara@alpha.test"),
				contains("Welcome"),
				contains("cara"),
				anyString()
		);

		// PASSWORD_BREACH_ALERT respects enabled flag and survives mail delivery failure
		this.emailTemplateService.sendSecurityNotificationAsync(
				this.realmA.id(),
				EmailTemplateKey.PASSWORD_BREACH_ALERT,
				EmailRecipient.fromUser(bob),
				"",
				java.util.Map.of(
						"flow_name", "Password change",
						"occurred_at", EmailTemplateService.formatUtcTimestamp(java.time.Instant.now())
				)
		);
		verify(this.emailSender, never()).send(
				eq(this.realmA.id()),
				eq("bob@alpha.test"),
				contains("compromised password"),
				anyString(),
				anyString()
		);

		RealmEmailTemplate breachDefault = DefaultEmailTemplates.defaultFor(
				this.realmA.id(), EmailTemplateKey.PASSWORD_BREACH_ALERT, null);
		this.emailTemplateService.updateTemplate(
				this.realmA.id(), EmailTemplateKey.PASSWORD_BREACH_ALERT, true, "",
				breachDefault.subject(), breachDefault.bodyHtml(), breachDefault.bodyText(), null, null);
		doThrow(new EmailDeliveryException("SMTP down"))
				.when(this.emailSender).send(eq(this.realmA.id()), eq("bob@alpha.test"), anyString(), anyString(), anyString());

		this.emailTemplateService.sendSecurityNotificationAsync(
				this.realmA.id(),
				EmailTemplateKey.PASSWORD_BREACH_ALERT,
				EmailRecipient.fromUser(bob),
				"",
				java.util.Map.of(
						"flow_name", "Password change",
						"occurred_at", EmailTemplateService.formatUtcTimestamp(java.time.Instant.now())
				)
		);
		verify(this.emailSender, timeout(3000)).send(
				eq(this.realmA.id()),
				eq("bob@alpha.test"),
				contains("compromised password"),
				contains("Password change"),
				anyString()
		);
	}

	@Test
	void clientKeyResolverRejectsUnknownRawQueryClientIdsToPreventBucketBloat() {
		this.clientService.create(this.realmA.id(), "known-spa", new OAuth2ClientSettings(
				"Known SPA",
				List.of(OAuth2ClientService.AUTH_METHOD_NONE),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
				List.of("https://known.alpha.test/cb"),
				List.of(),
				List.of("openid"),
				true,
				false,
				false,
				300,
				3600
		));

		MockHttpServletRequest unknownReq = new MockHttpServletRequest("POST", "/realms/et-alpha/login");
		unknownReq.setParameter("client_id", "random-attacker-garbage-9999");
		assertThat(ClientKeyResolver.resolveFromRequest(unknownReq, this.realmA.id(), this.clientService)).isEmpty();
		assertThat(unknownReq.getSession(false)).isNull();

		MockHttpServletRequest knownReq = new MockHttpServletRequest("POST", "/realms/et-alpha/login");
		knownReq.setParameter("client_id", "known-spa");
		assertThat(ClientKeyResolver.resolveFromRequest(knownReq, this.realmA.id(), this.clientService))
				.isEqualTo("known-spa");
	}

	private Cookie loginMasterAdmin() throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/master/login")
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

	private static void assertNoInlineScriptOrHandlers(String html) {
		assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find())
				.as("Expected no inline <script> tags")
				.isFalse();
		assertThat(INLINE_HANDLER_PATTERN.matcher(html).find())
				.as("Expected no inline on*= event handler attributes")
				.isFalse();
	}

	private static void assertMainContentInheritsHtmxBoost(String html) {
		int mainStart = html.indexOf("<main");
		int mainEnd = html.indexOf("</main>", mainStart);
		assertThat(mainStart).as("Expected <main> element").isGreaterThanOrEqualTo(0);
		assertThat(mainEnd).as("Expected </main> element").isGreaterThan(mainStart);
		String mainHtml = html.substring(mainStart, mainEnd);
		assertThat(mainHtml).contains("hx-boost=\"true\"");
		int contentStart = mainHtml.indexOf("id=\"main-content\"");
		assertThat(contentStart).as("Expected #main-content container").isGreaterThanOrEqualTo(0);
		assertThat(mainHtml.substring(contentStart)).doesNotContain("hx-boost=\"false\"");
	}

}
