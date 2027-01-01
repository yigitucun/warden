package com.yigitucun.warden.branding;

import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.application.RealmBrandingUpdate;
import com.yigitucun.warden.branding.domain.BrandingFontFamily;
import com.yigitucun.warden.branding.domain.BrandingTextOverrides;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig;
import com.yigitucun.warden.branding.domain.BrandingThemePresets;
import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.delegatedadmin.application.DelegatedRealmAdminService;
import com.yigitucun.warden.delegatedadmin.domain.DelegatedAdminAccessLevel;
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
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class AdminTextStudioIntegrationTest extends AbstractIntegrationTest {

	private static final String PASSWORD = "Text-Studio-Password-123!";
	private static final Pattern INLINE_SCRIPT_PATTERN = Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_STYLE_TAG_PATTERN = Pattern.compile("<style\\b", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_STYLE_ATTR_PATTERN = Pattern.compile("\\sstyle\\s*=", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_EVENT_HANDLER_PATTERN = Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);

	private static final String VALID_TEXT_OVERRIDES_JSON = """
			{
			  "en": {
			    "login": {
			      "pageTitle": "Sign in — ${realmName}",
			      "title": "Welcome to ${realmName} <script>alert(1)</script>",
			      "description": "Use your ${realmName} credentials.",
			      "buttonText": "Enter Workspace"
			    },
			    "signup": {
			      "buttonText": "Join ${realmName}"
			    }
			  },
			  "tr": {
			    "login": {
			      "title": "${realmName} Giriş",
			      "buttonText": "Çalışma Alanına Gir"
			    }
			  }
			}
			""";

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
	private DelegatedRealmAdminService delegatedRealmAdminService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm betaRealm;
	private User superAdmin;
	private User acmeDelegatedAdmin;
	private User acmeDelegatedViewer;

	@BeforeEach
	void setUp() {
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = this.roleService.getOrCreate(this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");

		this.superAdmin = this.userService.findByUsername(this.masterRealm.id(), "text-studio-super")
				.orElseGet(() -> this.userService.create(this.masterRealm.id(), "text-studio-super", "text-super@master.test", "Super", "Admin"));
		this.userService.unlock(this.masterRealm.id(), this.superAdmin.id());
		this.credentialService.setPassword(this.masterRealm.id(), this.superAdmin.id(), PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), this.superAdmin.id(), adminRole.id());

		this.acmeRealm = this.realmService.create("acme-text", "Acme Text Studio");
		this.betaRealm = this.realmService.create("beta-text", "Beta Text Studio");

		this.acmeDelegatedAdmin = this.userService.create(this.masterRealm.id(), "acme-text-admin", "acme-text-admin@master.test", "Acme", "Admin");
		this.credentialService.setPassword(this.masterRealm.id(), this.acmeDelegatedAdmin.id(), PASSWORD);
		this.delegatedRealmAdminService.grant(
				this.acmeRealm.id(), this.acmeDelegatedAdmin.id(), DelegatedAdminAccessLevel.REALM_ADMIN, this.superAdmin.id());

		this.acmeDelegatedViewer = this.userService.create(this.masterRealm.id(), "acme-text-viewer", "acme-text-viewer@master.test", "Acme", "Viewer");
		this.credentialService.setPassword(this.masterRealm.id(), this.acmeDelegatedViewer.id(), PASSWORD);
		this.delegatedRealmAdminService.grant(
				this.acmeRealm.id(), this.acmeDelegatedViewer.id(), DelegatedAdminAccessLevel.REALM_VIEWER, this.superAdmin.id());

		this.jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
		this.jdbcClient.sql("DELETE FROM delegated_realm_admins").update();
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
	void brandingHubLinksToTextStudioAndDisplaysActiveOverrideCount() throws Exception {
		Cookie adminSession = loginMaster("text-studio-super");

		// Empty overrides -> shows "Default copy" and live link (never "Coming soon")
		MvcResult defaultHub = this.mockMvc.perform(get("/admin/realms/acme-text/branding").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("href=\"/admin/realms/acme-text/branding/text-studio\"")))
				.andExpect(content().string(not(containsString("Coming soon"))))
				.andExpect(content().string(containsString("Default copy")))
				.andReturn();
		assertStrictStudioCspHtml(defaultHub.getResponse().getContentAsString());

		// Seed 3 overrides across 2 locales -> Hub reflects override and locale count badges
		BrandingTextOverrides seeded = BrandingTextOverrides.of(Map.of(
				"en", Map.of("login", Map.of("title", "Hello", "buttonText", "Go")),
				"tr", Map.of("login", Map.of("title", "Merhaba"))
		));
		this.realmBrandingService.save(this.acmeRealm.id(), new RealmBrandingUpdate(
				"Acme Brand", null, null, null,
				null, null, null, null, null, null, null,
				null, null, null, null,
				BrandingThemeConfig.empty(), seeded
		));

		this.mockMvc.perform(get("/admin/realms/acme-text/branding").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("href=\"/admin/realms/acme-text/branding/text-studio\"")))
				.andExpect(content().string(containsString("3 custom overrides")))
				.andExpect(content().string(containsString("2 locales")))
				.andExpect(content().string(not(containsString("Default copy"))));
	}

	@Test
	void textStudioGetRendersStrictCspWorkspaceWithEnTrDefaultsAndEnforcesAccessBoundaries() throws Exception {
		// Unauthenticated request redirects to login
		this.mockMvc.perform(get("/admin/realms/acme-text/branding/text-studio"))
				.andExpect(status().is3xxRedirection());

		Cookie superSession = loginMaster("text-studio-super");

		MvcResult studioResult = this.mockMvc.perform(get("/admin/realms/acme-text/branding/text-studio")
						.cookie(superSession))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andExpect(header().string("Content-Security-Policy", containsString("font-src 'self'")))
				.andExpect(content().string(containsString("id=\"branding-text-studio\"")))
				.andExpect(content().string(not(containsString("id=\"sidebar\""))))
				.andExpect(content().string(containsString("src=\"/js/text-studio.js?v=")))
				.andExpect(content().string(containsString("href=\"/realms/acme-text/branding/theme.css\"")))
				.andExpect(content().string(containsString("data-initial-overrides=\"")))
				.andExpect(content().string(containsString("data-default-messages=\"")))
				.andExpect(content().string(containsString("data-schema=\"")))
				.andExpect(content().string(containsString("Sign in to your account")))
				.andExpect(content().string(containsString("Hesabınıza giriş yapın")))
				.andExpect(content().string(containsString("data-text-locale=\"en\"")))
				.andExpect(content().string(containsString("data-text-locale=\"tr\"")))
				.andExpect(content().string(containsString("data-text-mode=\"fields\"")))
				.andExpect(content().string(containsString("data-text-mode=\"json\"")))
				.andExpect(content().string(containsString("data-text-var-token=\"${realmName}\"")))
				.andExpect(content().string(containsString("data-text-var-token=\"${clientName}\"")))
				.andExpect(content().string(containsString("data-text-var-token=\"${organizationName}\"")))
				.andExpect(content().string(containsString("data-text-var-token=\"${connectionName}\"")))
				.andExpect(content().string(containsString("data-text-screen=\"login\"")))
				.andExpect(content().string(containsString("data-text-slot=\"title\"")))
				.andExpect(content().string(containsString("data-read-only=\"false\"")))
				.andReturn();
		assertStrictStudioCspHtml(studioResult.getResponse().getContentAsString());

		// Delegated REALM_ADMIN can access assigned realm, blocked (403) on unassigned & master realms
		Cookie delegatedAdminSession = loginMaster("acme-text-admin");
		this.mockMvc.perform(get("/admin/realms/acme-text/branding/text-studio").cookie(delegatedAdminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"branding-text-studio\"")))
				.andExpect(content().string(containsString("data-read-only=\"false\"")));

		this.mockMvc.perform(get("/admin/realms/beta-text/branding/text-studio").cookie(delegatedAdminSession))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(get("/admin/realms/master/branding/text-studio").cookie(delegatedAdminSession))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(post("/admin/realms/beta-text/branding/text-studio")
						.cookie(delegatedAdminSession)
						.with(csrf())
						.accept(MediaType.APPLICATION_JSON)
						.param("textOverridesJson", VALID_TEXT_OVERRIDES_JSON))
				.andExpect(status().isForbidden());

		// Delegated REALM_VIEWER sees read-only workspace and gets 403 on POST
		Cookie viewerSession = loginMaster("acme-text-viewer");
		this.mockMvc.perform(get("/admin/realms/acme-text/branding/text-studio").cookie(viewerSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data-read-only=\"true\"")))
				.andExpect(content().string(not(containsString("data-studio-save"))));
		this.mockMvc.perform(post("/admin/realms/acme-text/branding/text-studio")
						.cookie(viewerSession)
						.with(csrf())
						.accept(MediaType.APPLICATION_JSON)
						.param("textOverridesJson", VALID_TEXT_OVERRIDES_JSON))
				.andExpect(status().isForbidden());
	}

	@Test
	void textStudioPostPersistsOverridesPreservesThemeUpdatesLiveLoginAndRejectsInvalidOrUnprotectedRequests() throws Exception {
		Cookie delegatedAdminSession = loginMaster("acme-text-admin");

		// Pre-populate a custom visual theme + identity details to confirm POST text-studio preserves theme_config
		BrandingThemeConfig existingTheme = BrandingThemePresets.WARM_EDITORIAL.themeConfig();
		this.realmBrandingService.save(this.acmeRealm.id(), new RealmBrandingUpdate(
				"Acme Editorial", "https://cdn.acme.test/logo.svg", null, "https://cdn.acme.test/fav.ico",
				null, null, null, null, null, null, null,
				"https://support.acme.test", null, null, "Editorial Footer",
				existingTheme, BrandingTextOverrides.empty()
		));

		// 1. Missing CSRF token rejected with 403
		this.mockMvc.perform(post("/admin/realms/acme-text/branding/text-studio")
						.cookie(delegatedAdminSession)
						.accept(MediaType.APPLICATION_JSON)
						.param("textOverridesJson", VALID_TEXT_OVERRIDES_JSON))
				.andExpect(status().isForbidden());
		assertThat(this.realmBrandingService.getOrDefaults(this.acmeRealm.id()).textOverrides().isEmpty()).isTrue();

		// 2. Valid POST with Accept: application/json persists overrides & returns 200 JSON
		this.mockMvc.perform(post("/admin/realms/acme-text/branding/text-studio")
						.cookie(delegatedAdminSession)
						.with(csrf())
						.accept(MediaType.APPLICATION_JSON)
						.param("textOverridesJson", VALID_TEXT_OVERRIDES_JSON))
				.andExpect(status().isOk())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
				.andExpect(jsonPath("$.status").value("saved"))
				.andExpect(jsonPath("$.overrideCount").value(7))
				.andExpect(jsonPath("$.textOverrides.en.login.buttonText").value("Enter Workspace"))
				.andExpect(jsonPath("$.textOverrides.tr.login.buttonText").value("Çalışma Alanına Gir"));

		// Verify DB persistence & that theme_config + legacy fields remain completely untouched
		this.realmBrandingService.clearCache();
		RealmBranding saved = this.realmBrandingService.getOrDefaults(this.acmeRealm.id());
		assertThat(saved.displayName()).isEqualTo("Acme Editorial");
		assertThat(saved.logoUrl()).isEqualTo("https://cdn.acme.test/logo.svg");
		assertThat(saved.footerText()).isEqualTo("Editorial Footer");
		assertThat(saved.themeConfig()).isEqualTo(existingTheme);
		assertThat(saved.themeConfig().fonts().fontFamily()).isEqualTo(BrandingFontFamily.LORA);
		assertThat(saved.textOverrides().totalOverrideCount()).isEqualTo(7);

		// Verify live /realms/acme-text/login renders custom copy & HTML-escapes injected tags (beta-text isolated)
		this.mockMvc.perform(get("/realms/acme-text/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<title>Sign in — Acme Editorial</title>")))
				.andExpect(content().string(containsString("Welcome to Acme Editorial &lt;script&gt;alert(1)&lt;/script&gt;")))
				.andExpect(content().string(not(containsString("<script>alert(1)</script>"))))
				.andExpect(content().string(containsString("Use your Acme Editorial credentials.")))
				.andExpect(content().string(containsString("Enter Workspace")));

		this.mockMvc.perform(get("/realms/acme-text/login").param("lang", "tr"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Acme Editorial Giriş")))
				.andExpect(content().string(containsString("Çalışma Alanına Gir")));

		this.mockMvc.perform(get("/realms/beta-text/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("Enter Workspace"))));

		// Audit log recorded
		List<AuditLog> events = this.auditLogService.findPageByRealm(
				this.acmeRealm.id(), AuditAction.REALM_BRANDING_UPDATED.name(), 0, 10).items();
		assertThat(events).hasSize(1);
		assertThat(events.getFirst().actorUsername()).isEqualTo("acme-text-admin");
		assertThat(events.getFirst().details()).contains("studio=text");

		// 3. Reject invalid screen key with 400
		this.mockMvc.perform(post("/admin/realms/acme-text/branding/text-studio")
						.cookie(delegatedAdminSession)
						.with(csrf())
						.accept(MediaType.APPLICATION_JSON)
						.param("textOverridesJson", "{\"en\":{\"evil-screen\":{\"title\":\"Hi\"}}}"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").isNotEmpty());

		// 4. Reject invalid field key with 400
		this.mockMvc.perform(post("/admin/realms/acme-text/branding/text-studio")
						.cookie(delegatedAdminSession)
						.with(csrf())
						.accept(MediaType.APPLICATION_JSON)
						.param("textOverridesJson", "{\"en\":{\"login\":{\"unlistedField\":\"Hi\"}}}"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").isNotEmpty());

		// 5. Reject value exceeding 500 characters with 400 (HTML form fallback also returns 400)
		String overLimitJson = "{\"en\":{\"login\":{\"title\":\"" + "x".repeat(501) + "\"}}}";
		this.mockMvc.perform(post("/admin/realms/acme-text/branding/text-studio")
						.cookie(delegatedAdminSession)
						.with(csrf())
						.accept(MediaType.APPLICATION_JSON)
						.param("textOverridesJson", overLimitJson))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").isNotEmpty());

		this.mockMvc.perform(post("/admin/realms/acme-text/branding/text-studio")
						.cookie(delegatedAdminSession)
						.with(csrf())
						.param("textOverridesJson", overLimitJson))
				.andExpect(status().isBadRequest())
				.andExpect(content().string(containsString("data-variant=\"destructive\"")));

		// Existing saved overrides remained intact after rejected requests
		this.realmBrandingService.clearCache();
		assertThat(this.realmBrandingService.getOrDefaults(this.acmeRealm.id()).textOverrides().totalOverrideCount())
				.isEqualTo(7);

		// 6. Progressive HTML form submit clearing all overrides ("{}") redirects cleanly & preserves theme_config
		this.mockMvc.perform(post("/admin/realms/acme-text/branding/text-studio")
						.cookie(delegatedAdminSession)
						.with(csrf())
						.param("textOverridesJson", "{}"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/acme-text/branding/text-studio"));

		this.realmBrandingService.clearCache();
		RealmBranding cleared = this.realmBrandingService.getOrDefaults(this.acmeRealm.id());
		assertThat(cleared.textOverrides().isEmpty()).isTrue();
		assertThat(cleared.themeConfig()).isEqualTo(existingTheme);
	}

	private Cookie loginMaster(String username) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", username)
						.param("password", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

	private static void assertStrictStudioCspHtml(String html) {
		assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find())
				.as("HTML must not contain inline <script> blocks")
				.isFalse();
		assertThat(INLINE_STYLE_TAG_PATTERN.matcher(html).find())
				.as("HTML must not contain inline <style> tags")
				.isFalse();
		assertThat(INLINE_STYLE_ATTR_PATTERN.matcher(html).find())
				.as("HTML must not contain inline style= attributes")
				.isFalse();
		assertThat(INLINE_EVENT_HANDLER_PATTERN.matcher(html).find())
				.as("HTML must not contain inline on* event handlers")
				.isFalse();
	}

}
