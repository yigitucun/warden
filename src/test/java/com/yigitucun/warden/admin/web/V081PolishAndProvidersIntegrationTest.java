package com.yigitucun.warden.admin.web;

import java.util.List;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstilePolicy;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailProviderType;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import com.yigitucun.warden.realmconfig.application.RealmConfigDocument;
import com.yigitucun.warden.realmconfig.application.RealmExportService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.security.infrastructure.SecurityConfiguration;
import com.yigitucun.warden.security.infrastructure.WardenCspHeaderWriter;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class V081PolishAndProvidersIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "correct-horse-battery-staple";
	private static final Pattern INLINE_SCRIPT_PATTERN = Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_HANDLER_PATTERN = Pattern.compile("\\bon[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);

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
	private AttackProtectionSettingsService attackProtectionSettingsService;

	@Autowired
	private RealmSmtpService realmSmtpService;

	@Autowired
	private RealmExportService realmExportService;

	@MockitoBean
	private EmailSender emailSender;

	private Realm masterRealm;
	private Realm testRealm;
	private Cookie adminSession;

	@BeforeEach
	void setUp() throws Exception {
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = this.roleService.getOrCreate(this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "Admin");
		User admin = this.userService.findByUsername(this.masterRealm.id(), "admin")
				.orElseGet(() -> this.userService.create(this.masterRealm.id(), "admin", "admin@master.test", "Admin", "User"));
		this.credentialService.setPassword(this.masterRealm.id(), admin.id(), ADMIN_PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), admin.id(), adminRole.id());

		this.testRealm = this.realmService.findByName("v081-qa")
				.orElseGet(() -> this.realmService.create("v081-qa", "v081 QA"));
		this.adminSession = loginAsAdmin();
	}

	@AfterEach
	void tearDown() {
		this.realmService.findByName("v081-qa").ifPresent(r -> {
			this.clientService.findAllByRealm(r.id())
					.forEach(client -> this.clientService.delete(r.id(), client.id()));
			this.realmService.delete(r.id());
		});
	}

	@Test
	void statusBadgesAndSimplifiedSidebarRenderWithStrictCsp() throws Exception {
		MvcResult realmsPage = this.mockMvc.perform(get("/admin/realms").cookie(this.adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data-variant=\"status\"")))
				.andExpect(content().string(containsString("data-status=\"success\"")))
				.andExpect(content().string(containsString("Manage Realms")))
				.andExpect(content().string(containsString("New Realm")))
				.andExpect(content().string(containsString("data-sidebar-group=\"directory\"")))
				.andExpect(content().string(containsString("data-sidebar-group=\"applications\"")))
				.andExpect(content().string(containsString("data-sidebar-group=\"security\"")))
				.andExpect(content().string(containsString("data-sidebar-group=\"monitoring\"")))
				.andExpect(content().string(containsString("data-sidebar-group=\"configuration\"")))
				.andExpect(content().string(containsString("data-sidebar-section=\"global\"")))
				.andExpect(content().string(containsString("id=\"warden-command-dialog\"")))
				.andExpect(content().string(containsString("id=\"user-menu\"")))
				.andExpect(content().string(containsString("hx-boost=\"true\"")))
				.andExpect(content().string(not(containsString("admin-nav-management"))))
				.andReturn();
		assertStrictHtmlInvariants(realmsPage.getResponse().getContentAsString());

		String realmsHtml = realmsPage.getResponse().getContentAsString();
		org.assertj.core.api.Assertions.assertThat(realmsHtml)
				.containsPattern("href=\"/admin/realms\"\\s+aria-current=\"page\"")
				.doesNotContainPattern("href=\"/admin/realms/[^\"]+\"\\s+aria-current=\"page\"");

		// Active realm Settings highlights Settings, not Manage Realms
		MvcResult realmSettingsPage = this.mockMvc.perform(get("/admin/realms/v081-qa").cookie(this.adminSession))
				.andExpect(status().isOk())
				.andReturn();
		String settingsHtml = realmSettingsPage.getResponse().getContentAsString();
		org.assertj.core.api.Assertions.assertThat(settingsHtml)
				.containsPattern("href=\"/admin/realms/v081-qa\"\\s+aria-current=\"page\"")
				.doesNotContainPattern("href=\"/admin/realms\"\\s+aria-current=\"page\"");
		assertStrictHtmlInvariants(settingsHtml);

		// Unified Email tab navigation & backward-compatible /email-templates route
		MvcResult emailPage = this.mockMvc.perform(get("/admin/realms/v081-qa/email").cookie(this.adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data-variant=\"line\"")))
				.andExpect(content().string(containsString("/admin/realms/v081-qa/email-templates")))
				.andReturn();
		assertStrictHtmlInvariants(emailPage.getResponse().getContentAsString());

		MvcResult templatesPage = this.mockMvc.perform(get("/admin/realms/v081-qa/email-templates").cookie(this.adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data-variant=\"line\"")))
				.andExpect(content().string(containsString("data-variant=\"status\"")))
				.andReturn();
		assertStrictHtmlInvariants(templatesPage.getResponse().getContentAsString());
	}

	@Test
	void createClientParityPersistsAllFieldsAndEnforcesThirdPartyConsent() throws Exception {
		// Create SPA with third-party ownership (consent forced true even when omitted)
		this.mockMvc.perform(post("/admin/realms/v081-qa/clients")
						.with(csrf())
						.cookie(this.adminSession)
						.header("HX-Request", "true")
						.param("clientId", "spa-parity")
						.param("clientName", "SPA Parity")
						.param("applicationType", "SPA")
						.param("description", "Browser SPA with full parity")
						.param("firstParty", "false")
						.param("authenticationMethod", "none")
						.param("grantTypes", "authorization_code", "refresh_token")
						.param("redirectUris", "https://spa.example.test/callback")
						.param("postLogoutRedirectUris", "https://spa.example.test/")
						.param("allowedWebOrigins", "https://spa.example.test")
						.param("applicationLoginUri", "https://spa.example.test/login")
						.param("nonVerifiableCallbackOverride", "true")
						.param("scopes", "openid profile email")
						.param("requirePkce", "true")
						.param("accessTokenTtlSeconds", "600")
						.param("refreshTokenTtlSeconds", "3600"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Redirect", containsString("/admin/realms/v081-qa/clients/")));

		OAuth2Client spa = this.clientService.findByClientId(this.testRealm.id(), "spa-parity").orElseThrow();
		assertThat(spa.applicationType()).isEqualTo(OAuth2ApplicationType.SPA);
		assertThat(spa.description()).isEqualTo("Browser SPA with full parity");
		assertThat(spa.firstParty()).isFalse();
		assertThat(spa.requireConsent()).isTrue();
		assertThat(spa.allowedWebOrigins()).containsExactly("https://spa.example.test");
		assertThat(spa.applicationLoginUri()).isEqualTo("https://spa.example.test/login");
		assertThat(spa.nonVerifiableCallbackOverride()).isTrue();
		assertThat(spa.accessTokenTtlSeconds()).isEqualTo(600);
		assertThat(spa.tokenEndpointAuthSigningAlg()).isNull();

		// Create M2M client using tls_client_auth
		this.mockMvc.perform(post("/admin/realms/v081-qa/clients")
						.with(csrf())
						.cookie(this.adminSession)
						.header("HX-Request", "true")
						.param("clientId", "mtls-svc")
						.param("clientName", "mTLS Service")
						.param("applicationType", "M2M")
						.param("authenticationMethod", "tls_client_auth")
						.param("x509CertificateSubjectDn", "CN=billing,O=Warden")
						.param("grantTypes", "client_credentials")
						.param("accessTokenTtlSeconds", "900")
						.param("refreshTokenTtlSeconds", "86400"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Redirect", containsString("/admin/realms/v081-qa/clients/")));

		OAuth2Client mtls = this.clientService.findByClientId(this.testRealm.id(), "mtls-svc").orElseThrow();
		assertThat(mtls.usesTlsClientAuth()).isTrue();
		assertThat(mtls.x509CertificateSubjectDn()).contains("CN=billing");
	}

	@Test
	void multiProviderBotDetectionCspAndAltchaFlow() throws Exception {
		// 1. ALTCHA keeps strict 'self' CSP and exposes challenge JSON endpoint
		this.attackProtectionSettingsService.updateBotDetection(
				this.testRealm.id(), true, BotDetectionProvider.ALTCHA, null, null, false, "",
				TurnstilePolicy.ALWAYS, TurnstilePolicy.NEVER, TurnstilePolicy.NEVER,
				3, false, 1_000, 300
		);

		MvcResult loginAltcha = this.mockMvc.perform(get("/realms/v081-qa/login"))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", SecurityConfiguration.OAUTH2_CONTENT_SECURITY_POLICY))
				.andExpect(content().string(containsString("data-warden-altcha=\"true\"")))
				.andExpect(content().string(containsString("/js/warden-altcha.js")))
				.andReturn();
		assertStrictHtmlInvariants(loginAltcha.getResponse().getContentAsString());

		this.mockMvc.perform(get("/realms/v081-qa/bot-challenge").param("flow", "login"))
				.andExpect(status().isOk())
				.andExpect(header().string("Cache-Control", containsString("no-store")))
				.andExpect(content().string(containsString("\"algorithm\":\"SHA-256\"")));

		// Missing ALTCHA token rejects login before password auth
		this.mockMvc.perform(post("/realms/v081-qa/login")
						.with(csrf())
						.param("username", "nobody")
						.param("password", "wrong"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/v081-qa/login?error=bot_check"));

		// 2. reCAPTCHA v2 widens CSP strictly to google/gstatic
		this.attackProtectionSettingsService.updateBotDetection(
				this.testRealm.id(), true, BotDetectionProvider.RECAPTCHA_V2, "rc-site", "rc-secret", false, "",
				TurnstilePolicy.ALWAYS, TurnstilePolicy.NEVER, TurnstilePolicy.NEVER,
				3, true, 50_000, 300
		);
		this.mockMvc.perform(get("/realms/v081-qa/login"))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", WardenCspHeaderWriter.withoutFormAction(WardenCspHeaderWriter.RECAPTCHA_V2_CONTENT_SECURITY_POLICY)))
				.andExpect(content().string(containsString("class=\"g-recaptcha\"")));

		// 3. hCaptcha widens CSP strictly to hcaptcha domains
		this.attackProtectionSettingsService.updateBotDetection(
				this.testRealm.id(), true, BotDetectionProvider.HCAPTCHA, "hc-site", "hc-secret", false, "",
				TurnstilePolicy.ALWAYS, TurnstilePolicy.NEVER, TurnstilePolicy.NEVER,
				3, true, 50_000, 300
		);
		this.mockMvc.perform(get("/realms/v081-qa/login"))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", WardenCspHeaderWriter.withoutFormAction(WardenCspHeaderWriter.HCAPTCHA_CONTENT_SECURITY_POLICY)))
				.andExpect(content().string(containsString("class=\"h-captcha\"")));
	}

	@Test
	void emailHttpProviderEncryptsSecretClearsOnSwitchAndNeverExportsPlaintext() throws Exception {
		String resendKey = "re_test_key_never_leak_999";
		this.mockMvc.perform(post("/admin/realms/v081-qa/email")
						.with(csrf())
						.cookie(this.adminSession)
						.header("HX-Request", "true")
						.param("enabled", "true")
						.param("providerType", "RESEND")
						.param("fromAddress", "no-reply@v081.test")
						.param("fromName", "v081")
						.param("apiKey", resendKey))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString(resendKey))));

		RealmSmtpSettings saved = this.realmSmtpService.getOrDefaults(this.testRealm.id());
		assertThat(saved.providerType()).isEqualTo(EmailProviderType.RESEND);
		assertThat(saved.apiKeyEncrypted()).startsWith("v2:k1:");
		assertThat(saved.toString()).doesNotContain(resendKey);

		// Export must preserve provider metadata and NEVER export apiKey
		RealmConfigDocument doc = this.realmExportService.exportDocument(this.testRealm.id());
		assertThat(doc.realm().smtp().providerType()).isEqualTo("RESEND");
		assertThat(doc.realm().smtp().apiKey()).isNull();

		// Send test routes through EmailSender bean
		this.mockMvc.perform(post("/admin/realms/v081-qa/email/test")
						.with(csrf())
						.cookie(this.adminSession)
						.header("HX-Request", "true")
						.param("recipient", "qa@v081.test"))
				.andExpect(status().isOk());
		verify(this.emailSender).send(eq(this.testRealm.id()), eq("qa@v081.test"), any(), any(), any());

		// Switching provider to SENDGRID without supplying a new key must be rejected (422)
		// and preserve submitted provider selection without falsely displaying old provider's configured badge
		this.mockMvc.perform(post("/admin/realms/v081-qa/email")
						.with(csrf())
						.cookie(this.adminSession)
						.header("HX-Request", "true")
						.param("enabled", "true")
						.param("providerType", "SENDGRID")
						.param("providerRegion", "eu")
						.param("fromAddress", "no-reply@v081.test"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(org.hamcrest.Matchers.matchesPattern("(?s).*value=\"SENDGRID\"\\s+checked.*")))
				.andExpect(content().string(not(containsString("clearApiKey"))));

		// Invalid Mailgun domain must return 422 and preserve MAILGUN selection + submitted domain without old key badge
		this.mockMvc.perform(post("/admin/realms/v081-qa/email")
						.with(csrf())
						.cookie(this.adminSession)
						.header("HX-Request", "true")
						.param("enabled", "true")
						.param("providerType", "MAILGUN")
						.param("providerRegion", "eu")
						.param("providerDomain", "../evil")
						.param("fromAddress", "no-reply@v081.test"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(org.hamcrest.Matchers.matchesPattern("(?s).*value=\"MAILGUN\"\\s+checked.*")))
				.andExpect(content().string(containsString("value=\"../evil\"")))
				.andExpect(content().string(not(containsString("clearApiKey"))));
	}

	@Test
	void createClientEnforcesPkceServerSideForPublicClients() throws Exception {
		this.mockMvc.perform(post("/admin/realms/v081-qa/clients")
						.with(csrf())
						.cookie(this.adminSession)
						.header("HX-Request", "true")
						.param("clientId", "spa-no-pkce")
						.param("clientName", "SPA No PKCE")
						.param("applicationType", "SPA")
						.param("authenticationMethod", "none")
						.param("grantTypes", "authorization_code")
						.param("redirectUris", "https://spa.example.test/callback")
						.param("scopes", "openid profile email")
						.param("requirePkce", "false")
						.param("accessTokenTtlSeconds", "600")
						.param("refreshTokenTtlSeconds", "3600"))
				.andExpect(status().isUnprocessableContent());

		assertThat(this.clientService.findByClientId(this.testRealm.id(), "spa-no-pkce")).isEmpty();
	}

	private void assertStrictHtmlInvariants(String html) {
		assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find()).as("No inline <script> allowed").isFalse();
		assertThat(INLINE_HANDLER_PATTERN.matcher(html).find()).as("No inline on*= handler allowed").isFalse();
	}

	private Cookie loginAsAdmin() throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", "admin")
						.param("password", ADMIN_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		return result.getResponse().getCookie("SESSION");
	}

}
