package com.yigitucun.warden.branding;

import java.util.List;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.application.RealmBrandingUpdate;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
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
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class RealmBrandingIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "Admin-Correct-Password-123!";
	private static final Pattern INLINE_SCRIPT_PATTERN = Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_STYLE_TAG_PATTERN = Pattern.compile("<style\\b", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_EVENT_HANDLER_PATTERN = Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private RealmBrandingService realmBrandingService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm betaRealm;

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

		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		this.betaRealm = this.realmService.create("beta", "Beta Inc");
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
				this.userService.findAllByRealm(realm.id()).forEach(user -> {
					this.credentialService.deleteAllForUser(realm.id(), user.id());
					this.userService.delete(realm.id(), user.id());
				});
				this.realmService.delete(realm.id());
			}
		}
		this.userService.findAllByRealm(this.masterRealm.id()).forEach(user -> {
			this.credentialService.deleteAllForUser(this.masterRealm.id(), user.id());
			this.userService.delete(this.masterRealm.id(), user.id());
		});
	}

	@Test
	void brandingCssIsPublicReturnsEmptyWhenUncustomizedAndUpdatesEtagOnSaveAndReset() throws Exception {
		// Uncustomized realm returns empty CSS with ETag and short Cache-Control
		MvcResult initialResult = this.mockMvc.perform(get("/realms/acme/branding.css"))
				.andExpect(status().isOk())
				.andExpect(content().contentType("text/css; charset=UTF-8"))
				.andExpect(content().string(""))
				.andExpect(header().exists("ETag"))
				.andExpect(header().string("Cache-Control", containsString("max-age=60")))
				.andExpect(header().string("Cache-Control", not(containsString("no-store"))))
				.andReturn();

		String initialEtag = initialResult.getResponse().getHeader("ETag");
		assertThat(initialEtag).isNotBlank();

		// Matching If-None-Match returns 304 Not Modified
		this.mockMvc.perform(get("/realms/acme/branding.css").header("If-None-Match", initialEtag))
				.andExpect(status().isNotModified())
				.andExpect(header().string("ETag", initialEtag));

		// Save custom branding for acme
		this.realmBrandingService.save(this.acmeRealm.id(), new RealmBrandingUpdate(
				"Acme SSO",
				"https://cdn.acme.test/logo.svg",
				"/images/acme-dark.svg",
				"/images/acme-favicon.ico",
				"#2563eb",
				"#facc15",
				"#f8fafc",
				"#09090b",
				"#ffffff",
				"#18181b",
				"sharp",
				"mailto:support@acme.test",
				"https://acme.test/privacy",
				"https://acme.test/terms",
				"Acme Identity Platform"
		));

		// Old ETag now returns 200 OK with updated CSS and new ETag
		MvcResult updatedResult = this.mockMvc.perform(
						get("/realms/acme/branding.css").header("If-None-Match", initialEtag))
				.andExpect(status().isOk())
				.andExpect(content().contentType("text/css; charset=UTF-8"))
				.andExpect(content().string(containsString(":root {")))
				.andExpect(content().string(containsString("--radius: 0px;")))
				.andExpect(content().string(containsString(":root:not(.dark) {")))
				.andExpect(content().string(containsString("--primary: #2563eb;")))
				.andExpect(content().string(containsString("--primary-foreground: #ffffff;")))
				.andExpect(content().string(containsString("--background: #f8fafc;")))
				.andExpect(content().string(containsString("--card: #ffffff;")))
				.andExpect(content().string(containsString(".dark {")))
				.andExpect(content().string(containsString("--primary: #facc15;")))
				.andExpect(content().string(containsString("--primary-foreground: #0a0a0a;")))
				.andExpect(content().string(containsString("--background: #09090b;")))
				.andExpect(content().string(containsString("--card: #18181b;")))
				.andReturn();

		String updatedEtag = updatedResult.getResponse().getHeader("ETag");
		assertThat(updatedEtag).isNotBlank().isNotEqualTo(initialEtag);

		// New ETag returns 304 Not Modified
		this.mockMvc.perform(get("/realms/acme/branding.css").header("If-None-Match", updatedEtag))
				.andExpect(status().isNotModified())
				.andExpect(header().string("ETag", updatedEtag));

		// Other realm remains isolated and uncustomized
		this.mockMvc.perform(get("/realms/beta/branding.css"))
				.andExpect(status().isOk())
				.andExpect(content().string(""));

		// Reset reverts acme back to empty CSS and original ETag
		this.realmBrandingService.reset(this.acmeRealm.id());
		this.mockMvc.perform(get("/realms/acme/branding.css").header("If-None-Match", updatedEtag))
				.andExpect(status().isOk())
				.andExpect(content().string(""))
				.andExpect(header().string("ETag", initialEtag));
	}

	@Test
	void brandingCssReturnsNotFoundForUnknownOrDisabledRealm() throws Exception {
		this.mockMvc.perform(get("/realms/does-not-exist/branding.css"))
				.andExpect(status().isNotFound());

		this.realmService.setEnabled(this.betaRealm.id(), false);
		this.mockMvc.perform(get("/realms/beta/branding.css"))
				.andExpect(status().isNotFound());
	}

	@Test
	void authPagesRenderDefaultAndBrandedContentWithStylesheetOrderCspAndNoInlineScripts() throws Exception {
		// Default (uncustomized) login page
		MvcResult defaultLogin = this.mockMvc.perform(get("/realms/acme/login"))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", containsString("img-src 'self' data: https:;")))
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andExpect(header().string("Content-Security-Policy", containsString("object-src 'none'")))
				.andExpect(header().string("Content-Security-Policy", containsString("frame-ancestors 'none'")))
				.andExpect(content().string(containsString("href=\"/images/favicon.svg?v=")))
				.andExpect(content().string(containsString("href=\"/realms/acme/branding.css\"")))
				.andReturn();

		String defaultHtml = defaultLogin.getResponse().getContentAsString();
		assertStylesheetOrder(defaultHtml, "/realms/acme/branding.css");
		assertNoInlineScriptsOrStyles(defaultHtml);

		// Configure custom branding with HTML characters in footerText to verify escaping
		this.realmBrandingService.save(this.acmeRealm.id(), new RealmBrandingUpdate(
				"Acme Identity",
				"https://cdn.acme.test/logo-light.svg",
				"https://cdn.acme.test/logo-dark.svg",
				"https://cdn.acme.test/favicon.ico",
				"#2563eb",
				null,
				null,
				null,
				null,
				null,
				"lg",
				"mailto:support@acme.test",
				"https://acme.test/privacy",
				"https://acme.test/terms",
				"Acme <script>alert(1)</script> Footer"
		));

		// Branded login page
		MvcResult brandedLogin = this.mockMvc.perform(get("/realms/acme/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Acme Identity")))
				.andExpect(content().string(containsString("src=\"https://cdn.acme.test/logo-light.svg\"")))
				.andExpect(content().string(containsString("src=\"https://cdn.acme.test/logo-dark.svg\"")))
				.andExpect(content().string(containsString("href=\"https://cdn.acme.test/favicon.ico\"")))
				.andExpect(content().string(containsString("href=\"mailto:support@acme.test\"")))
				.andExpect(content().string(containsString("href=\"https://acme.test/privacy\"")))
				.andExpect(content().string(containsString("href=\"https://acme.test/terms\"")))
				.andExpect(content().string(containsString("Acme &lt;script&gt;alert(1)&lt;/script&gt; Footer")))
				.andExpect(content().string(not(containsString("<script>alert(1)</script>"))))
				.andReturn();

		String brandedLoginHtml = brandedLogin.getResponse().getContentAsString();
		assertStylesheetOrder(brandedLoginHtml, "/realms/acme/branding.css");
		assertNoInlineScriptsOrStyles(brandedLoginHtml);

		// Light-only color override must NOT leak into .dark
		this.mockMvc.perform(get("/realms/acme/branding.css"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString(":root:not(.dark) {")))
				.andExpect(content().string(not(containsString(".dark {"))));

		// Branded registration page
		this.realmService.updateSelfServiceSettings(this.acmeRealm.id(), true, false, true);
		MvcResult brandedRegister = this.mockMvc.perform(get("/realms/acme/register"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Acme Identity")))
				.andExpect(content().string(containsString("href=\"/realms/acme/branding.css?v=")))
				.andReturn();
		assertStylesheetOrder(brandedRegister.getResponse().getContentAsString(), "/realms/acme/branding.css");
		assertNoInlineScriptsOrStyles(brandedRegister.getResponse().getContentAsString());

		// Branded realm error page (404 renders frameless layout with realm branding stylesheet and Back to Sign In action for unauthenticated users)
		MvcResult brandedError = this.mockMvc.perform(get("/error")
						.accept(MediaType.TEXT_HTML)
						.requestAttr(RequestDispatcher.ERROR_STATUS_CODE, 404)
						.requestAttr(RequestDispatcher.ERROR_REQUEST_URI, "/realms/acme/nonexistent"))
				.andExpect(status().isNotFound())
				.andExpect(content().string(containsString("Page Not Found")))
				.andExpect(content().string(containsString("href=\"/realms/acme/branding.css\"")))
				.andExpect(content().string(containsString("href=\"/realms/acme/login\"")))
				.andReturn();
		assertStylesheetOrder(brandedError.getResponse().getContentAsString(), "/realms/acme/branding.css");
		assertNoInlineScriptsOrStyles(brandedError.getResponse().getContentAsString());
	}

	@Test
	void adminCanViewSaveValidateAndResetRealmBrandingWithAuditLogsAndNoInlineScripts() throws Exception {
		Cookie adminSession = loginAsMasterAdmin();

		// GET Admin Branding page (Redesigned Hub)
		MvcResult getResult = this.mockMvc.perform(get("/admin/realms/acme/branding").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", containsString("img-src 'self' data: https:;")))
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andExpect(content().string(containsString("id=\"realm-branding-form\"")))
				.andExpect(content().string(containsString("href=\"/admin/realms/acme/branding/theme-studio\"")))
				.andExpect(content().string(containsString("href=\"/realms/acme/login\"")))
				.andReturn();
		assertNoInlineScriptsOrStyles(getResult.getResponse().getContentAsString());

		// POST valid branding via htmx
		this.mockMvc.perform(post("/admin/realms/acme/branding")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("displayName", "Acme Branded")
						.param("logoUrl", "https://cdn.acme.test/logo.svg")
						.param("primaryColorLight", "#1d4ed8")
						.param("primaryColorDark", "#93c5fd")
						.param("borderRadius", "md")
						.param("supportUrl", "https://support.acme.test")
						.param("footerText", "Powered by Acme"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Branding settings saved.")));

		List<AuditLog> updateEvents = this.auditLogService.findPageByRealm(
				this.acmeRealm.id(), AuditAction.REALM_BRANDING_UPDATED.name(), 0, 10).items();
		assertThat(updateEvents).hasSize(1);
		assertThat(updateEvents.getFirst().targetType()).isEqualTo("REALM_BRANDING");
		assertThat(updateEvents.getFirst().actorUsername()).isEqualTo("admin");

		// POST invalid URL returns 422 with inline error and preserves existing DB record
		this.mockMvc.perform(post("/admin/realms/acme/branding")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("logoUrl", "javascript:alert(1)"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("data-variant=\"destructive\"")));

		assertThat(this.realmBrandingService.getOrDefaults(this.acmeRealm.id()).displayName())
				.isEqualTo("Acme Branded");

		// POST reset via htmx clears branding and emits audit log
		this.mockMvc.perform(post("/admin/realms/acme/branding/reset")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Branding settings reset to defaults.")));

		assertThat(this.realmBrandingService.getOrDefaults(this.acmeRealm.id()).isCustomized()).isFalse();
		List<AuditLog> resetEvents = this.auditLogService.findPageByRealm(
				this.acmeRealm.id(), AuditAction.REALM_BRANDING_RESET.name(), 0, 10).items();
		assertThat(resetEvents).hasSize(1);
		assertThat(resetEvents.getFirst().targetType()).isEqualTo("REALM_BRANDING");
	}

	private Cookie loginAsMasterAdmin() throws Exception {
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

	private static void assertStylesheetOrder(String html, String brandingHref) {
		int mainCssIdx = html.indexOf("href=\"/css/main.css?v=");
		int brandingCssIdx = html.indexOf("href=\"" + brandingHref + "\"");
		if (brandingCssIdx < 0) {
			brandingCssIdx = html.indexOf("href=\"" + brandingHref + "?v=");
		}
		assertThat(mainCssIdx).isGreaterThan(-1);
		assertThat(brandingCssIdx).isGreaterThan(mainCssIdx);
	}

	private static void assertNoInlineScriptsOrStyles(String html) {
		assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find())
				.as("HTML must not contain inline <script> blocks")
				.isFalse();
		assertThat(INLINE_STYLE_TAG_PATTERN.matcher(html).find())
				.as("HTML must not contain inline <style> tags")
				.isFalse();
		assertThat(INLINE_EVENT_HANDLER_PATTERN.matcher(html).find())
				.as("HTML must not contain inline on* event handlers")
				.isFalse();
	}

}
