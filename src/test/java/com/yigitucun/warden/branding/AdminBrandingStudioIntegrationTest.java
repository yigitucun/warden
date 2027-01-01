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
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.LogoPosition;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.PageLayout;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.ShapeStyle;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.SocialButtonsLayout;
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
class AdminBrandingStudioIntegrationTest extends AbstractIntegrationTest {

	private static final String PASSWORD = "Studio-Password-123!";
	private static final Pattern INLINE_SCRIPT_PATTERN = Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_STYLE_TAG_PATTERN = Pattern.compile("<style\\b", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_STYLE_ATTR_PATTERN = Pattern.compile("\\sstyle\\s*=", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_EVENT_HANDLER_PATTERN = Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);

	private static final String VALID_THEME_JSON = """
			{
			  "colors": {
			    "primaryButton": "#4f46e5",
			    "primaryButtonLabel": "#ffffff",
			    "secondaryButtonBorder": "#cbd5e1",
			    "secondaryButtonLabel": "#0f172a",
			    "baseFocusColor": "#4f46e5",
			    "baseHoverColor": "#eef2ff",
			    "linksColor": "#4338ca",
			    "headerText": "#0f172a",
			    "bodyText": "#475569",
			    "widgetBackground": "#ffffff",
			    "inputBackground": "#ffffff",
			    "inputBorder": "#cbd5e1",
			    "inputText": "#0f172a",
			    "readOnlyBackground": "#f1f5f9",
			    "pageBackground": "#eef2ff"
			  },
			  "fonts": {
			    "fontFamily": "LORA",
			    "referenceTextSizePx": 16,
			    "titleSizePct": 160,
			    "titleBold": true,
			    "subtitleSizePct": 90,
			    "subtitleBold": false,
			    "bodySizePct": 90,
			    "bodyBold": false,
			    "buttonsSizePct": 100,
			    "buttonsBold": true,
			    "inputLabelsSizePct": 100,
			    "inputLabelsBold": false,
			    "linksSizePct": 90,
			    "linksBold": true,
			    "linksStyle": "UNDERLINED"
			  },
			  "borders": {
			    "buttonBorderWeightPx": 2,
			    "buttonsStyle": "PILL",
			    "buttonBorderRadiusPx": 32,
			    "inputBorderWeightPx": 1,
			    "inputsStyle": "ROUNDED",
			    "inputBorderRadiusPx": 8,
			    "widgetCornerRadiusPx": 16,
			    "widgetBorderWeightPx": 1,
			    "showWidgetShadow": true
			  },
			  "widget": {
			    "logoPosition": "LEFT",
			    "logoUrl": "https://cdn.acme.test/studio-logo.svg",
			    "logoHeightPx": 56,
			    "headerTextAlignment": "LEFT",
			    "socialButtonsLayout": "TOP"
			  },
			  "page": {
			    "faviconUrl": "https://cdn.acme.test/studio-fav.ico",
			    "pageLayout": "RIGHT",
			    "backgroundColor": "#eef2ff",
			    "backgroundImageUrl": "https://cdn.acme.test/studio-bg.jpg"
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

		this.superAdmin = this.userService.findByUsername(this.masterRealm.id(), "studio-super")
				.orElseGet(() -> this.userService.create(this.masterRealm.id(), "studio-super", "super@master.test", "Super", "Admin"));
		this.userService.unlock(this.masterRealm.id(), this.superAdmin.id());
		this.credentialService.setPassword(this.masterRealm.id(), this.superAdmin.id(), PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), this.superAdmin.id(), adminRole.id());

		this.acmeRealm = this.realmService.create("acme-studio", "Acme Studio");
		this.betaRealm = this.realmService.create("beta-studio", "Beta Studio");

		this.acmeDelegatedAdmin = this.userService.create(this.masterRealm.id(), "acme-admin", "acme-admin@master.test", "Acme", "Admin");
		this.credentialService.setPassword(this.masterRealm.id(), this.acmeDelegatedAdmin.id(), PASSWORD);
		this.delegatedRealmAdminService.grant(
				this.acmeRealm.id(), this.acmeDelegatedAdmin.id(), DelegatedAdminAccessLevel.REALM_ADMIN, this.superAdmin.id());

		this.acmeDelegatedViewer = this.userService.create(this.masterRealm.id(), "acme-viewer", "acme-viewer@master.test", "Acme", "Viewer");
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
	void brandingHubRendersQuickBrandingCardAccurateBadgesAndPreservesThemeLegalAndTextOverrides() throws Exception {
		Cookie adminSession = loginMaster("studio-super");

		// Pre-populate Indigo SaaS (Plus Jakarta Sans) with logoPosition=NONE, pageLayout=RIGHT, legal links, and text overrides
		BrandingThemeConfig indigoBase = BrandingThemePresets.INDIGO_SAAS.themeConfig();
		BrandingThemeConfig customIndigo = new BrandingThemeConfig(
				indigoBase.colors(),
				indigoBase.fonts(),
				indigoBase.borders(),
				new BrandingThemeConfig.Widget(
						LogoPosition.NONE,
						"https://cdn.acme.test/logo.svg",
						indigoBase.widget().logoHeightPx(),
						indigoBase.widget().headerTextAlignment(),
						indigoBase.widget().socialButtonsLayout()
				),
				new BrandingThemeConfig.Page(
						"https://cdn.acme.test/fav.ico",
						PageLayout.RIGHT,
						indigoBase.page().backgroundColor(),
						indigoBase.page().backgroundImageUrl()
				)
		);
		BrandingTextOverrides seededText = BrandingTextOverrides.of(Map.of(
				"en", Map.of("login", Map.of("buttonText", "Enter Now"))
		));
		this.realmBrandingService.save(this.acmeRealm.id(), new RealmBrandingUpdate(
				"Acme Corp", "https://cdn.acme.test/logo.svg", null, "https://cdn.acme.test/fav.ico",
				"#4f46e5", "#4f46e5", "#eef2ff", "#eef2ff", "#ffffff", "#ffffff", "lg",
				"https://support.acme.test", "https://acme.test/privacy", "https://acme.test/terms", "Acme Footer",
				customIndigo,
				seededText
		));

		MvcResult hubResult = this.mockMvc.perform(get("/admin/realms/acme-studio/branding").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("href=\"/admin/realms/acme-studio/branding/theme-studio\"")))
				.andExpect(content().string(containsString("href=\"/admin/realms/acme-studio/branding/text-studio\"")))
				.andExpect(content().string(containsString("hx-boost=\"false\"")))
				.andExpect(content().string(containsString("href=\"/realms/acme-studio/login\"")))
				.andExpect(content().string(containsString("Font: Plus Jakarta Sans")))
				.andExpect(content().string(not(containsString("Font: Geist"))))
				.andExpect(content().string(containsString("Layout: Right")))
				.andExpect(content().string(containsString("1 custom overrides")))
				.andExpect(content().string(containsString("id=\"realm-branding-form\"")))
				.andExpect(content().string(containsString("data-hub-preview-stage")))
				.andExpect(content().string(containsString("Acme Corp")))
				.andReturn();
		assertStrictStudioCspHtml(hubResult.getResponse().getContentAsString());

		// Save ONLY the 4 Quick Branding fields -> updates both legacy & theme_config without clobbering font, layout, logoPosition, legal, or text_overrides
		this.mockMvc.perform(post("/admin/realms/acme-studio/branding")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("displayName", "Acme Quick")
						.param("logoUrl", "https://cdn.acme.test/quick-logo.svg")
						.param("primaryColor", "#2563eb")
						.param("pageBackground", "#f8fafc"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Font: Plus Jakarta Sans")))
				.andExpect(content().string(containsString("Layout: Right")));

		this.realmBrandingService.clearCache();
		RealmBranding updated = this.realmBrandingService.getOrDefaults(this.acmeRealm.id());
		assertThat(updated.displayName()).isEqualTo("Acme Quick");
		assertThat(updated.logoUrl()).isEqualTo("https://cdn.acme.test/quick-logo.svg");
		assertThat(updated.primaryColorLight()).isEqualTo("#2563eb");
		assertThat(updated.primaryColorDark()).isEqualTo("#2563eb");
		assertThat(updated.pageBgLight()).isEqualTo("#f8fafc");
		assertThat(updated.pageBgDark()).isEqualTo("#f8fafc");
		assertThat(updated.themeConfig().colors().primaryButton()).isEqualTo("#2563eb");
		assertThat(updated.themeConfig().colors().pageBackground()).isEqualTo("#f8fafc");
		assertThat(updated.themeConfig().page().backgroundColor()).isEqualTo("#f8fafc");
		assertThat(updated.themeConfig().widget().logoUrl()).isEqualTo("https://cdn.acme.test/quick-logo.svg");
		// Preserved properties
		assertThat(updated.themeConfig().fonts().fontFamily()).isEqualTo(BrandingFontFamily.PLUS_JAKARTA_SANS);
		assertThat(updated.themeConfig().page().pageLayout()).isEqualTo(PageLayout.RIGHT);
		assertThat(updated.themeConfig().widget().logoPosition()).isEqualTo(LogoPosition.NONE);
		assertThat(updated.faviconUrl()).isEqualTo("https://cdn.acme.test/fav.ico");
		assertThat(updated.supportUrl()).isEqualTo("https://support.acme.test");
		assertThat(updated.privacyUrl()).isEqualTo("https://acme.test/privacy");
		assertThat(updated.termsUrl()).isEqualTo("https://acme.test/terms");
		assertThat(updated.footerText()).isEqualTo("Acme Footer");
		assertThat(updated.textOverrides()).isEqualTo(seededText);

		// Verify Hub GET still displays Plus Jakarta Sans badge after Quick Branding save
		this.mockMvc.perform(get("/admin/realms/acme-studio/branding").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Font: Plus Jakarta Sans")))
				.andExpect(content().string(containsString("Layout: Right")));

		// Backward compatibility: older callers posting supportUrl/footerText still work
		this.mockMvc.perform(post("/admin/realms/acme-studio/branding")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("supportUrl", "https://help.acme.test")
						.param("footerText", "Legacy Footer"))
				.andExpect(status().isOk());

		this.realmBrandingService.clearCache();
		RealmBranding compat = this.realmBrandingService.getOrDefaults(this.acmeRealm.id());
		assertThat(compat.displayName()).isEqualTo("Acme Quick");
		assertThat(compat.supportUrl()).isEqualTo("https://help.acme.test");
		assertThat(compat.footerText()).isEqualTo("Legacy Footer");
		assertThat(compat.themeConfig().fonts().fontFamily()).isEqualTo(BrandingFontFamily.PLUS_JAKARTA_SANS);
	}

	@Test
	void brandDisplayNameAndLogoPositionNoneSyncAcrossLiveLoginThemeStudioAndTextStudio() throws Exception {
		Cookie superSession = loginMaster("studio-super");

		// Configure master realm with Brand display name = "Auth0" and logoPosition = NONE
		BrandingThemeConfig base = BrandingThemePresets.INDIGO_SAAS.themeConfig();
		BrandingThemeConfig hiddenLogoTheme = new BrandingThemeConfig(
				base.colors(),
				base.fonts(),
				base.borders(),
				new BrandingThemeConfig.Widget(
						LogoPosition.NONE,
						null,
						base.widget().logoHeightPx(),
						base.widget().headerTextAlignment(),
						base.widget().socialButtonsLayout()
				),
				base.page()
		);
		try {
			this.realmBrandingService.save(this.masterRealm.id(), new RealmBrandingUpdate(
					"Auth0", null, null, null,
					null, null, null, null, null, null, null,
					null, null, null, null,
					hiddenLogoTheme, BrandingTextOverrides.empty()
			));

			// 1. Live /realms/master/login renders Auth0 (NOT Master) in <title> and card heading, and omits .wb-auth-brand
			MvcResult liveLogin = this.mockMvc.perform(get("/realms/master/login"))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("<title>Sign in - Auth0</title>")))
					.andExpect(content().string(containsString(">Auth0</h1>")))
					.andExpect(content().string(not(containsString(">Master</h1>"))))
					.andExpect(content().string(containsString("data-logo-position=\"none\"")))
					.andExpect(content().string(not(containsString("class=\"wb-auth-brand"))))
					.andReturn();
			assertStrictStudioCspHtml(liveLogin.getResponse().getContentAsString());

			// 2. Visual Theme Studio emits data-logo-position="none", hides brand row, and displays Auth0
			MvcResult themeStudio = this.mockMvc.perform(get("/admin/realms/master/branding/theme-studio")
							.cookie(superSession))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("data-logo-position=\"none\"")))
					.andExpect(content().string(containsString("data-studio-tab=\"brand\"")))
					.andExpect(content().string(containsString("data-studio-brand-field=\"displayName\"")))
					.andExpect(content().string(containsString(">Auth0</h2>")))
					.andReturn();
			assertStrictStudioCspHtml(themeStudio.getResponse().getContentAsString());

			// 3. Text Studio emits data-logo-position="none", loads theme.css, and uses Auth0 in defaults & preview
			MvcResult textStudio = this.mockMvc.perform(get("/admin/realms/master/branding/text-studio")
							.cookie(superSession))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("data-logo-position=\"none\"")))
					.andExpect(content().string(containsString("href=\"/realms/master/branding/theme.css?v=")))
					.andExpect(content().string(containsString("Sign in - Auth0")))
					.andExpect(content().string(containsString(">Auth0</h2>")))
					.andReturn();
			assertStrictStudioCspHtml(textStudio.getResponse().getContentAsString());
		}
		finally {
			this.realmBrandingService.reset(this.masterRealm.id());
		}
	}

	@Test
	void themeStudioSavesBrandAndLegalAtomicallyRendersLiveFooterAndRejectsUnsafeLegalUrls() throws Exception {
		Cookie delegatedAdminSession = loginMaster("acme-admin");

		// 1. Save theme + Brand & Legal fields atomically
		this.mockMvc.perform(post("/admin/realms/acme-studio/branding/theme-studio")
						.cookie(delegatedAdminSession)
						.with(csrf())
						.accept(MediaType.APPLICATION_JSON)
						.param("themeConfigJson", VALID_THEME_JSON)
						.param("displayName", "Acme Identity Cloud")
						.param("footerText", "© 2026 Acme Identity Cloud")
						.param("supportUrl", "https://support.acme.test")
						.param("privacyUrl", "https://acme.test/privacy")
						.param("termsUrl", "https://acme.test/terms"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("saved"))
				.andExpect(jsonPath("$.brand.displayName").value("Acme Identity Cloud"))
				.andExpect(jsonPath("$.brand.footerText").value("© 2026 Acme Identity Cloud"))
				.andExpect(jsonPath("$.brand.supportUrl").value("https://support.acme.test"))
				.andExpect(jsonPath("$.brand.privacyUrl").value("https://acme.test/privacy"))
				.andExpect(jsonPath("$.brand.termsUrl").value("https://acme.test/terms"));

		// Verify live /realms/acme-studio/login renders Brand & Legal fields
		this.mockMvc.perform(get("/realms/acme-studio/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<title>Sign in - Acme Identity Cloud</title>")))
				.andExpect(content().string(containsString(">Acme Identity Cloud</h1>")))
				.andExpect(content().string(containsString("© 2026 Acme Identity Cloud")))
				.andExpect(content().string(containsString("href=\"https://support.acme.test\"")))
				.andExpect(content().string(containsString("href=\"https://acme.test/privacy\"")))
				.andExpect(content().string(containsString("href=\"https://acme.test/terms\"")));

		// 2. Reject javascript: legal URLs with 400 and leave saved state untouched
		for (String paramName : List.of("supportUrl", "privacyUrl", "termsUrl")) {
			this.mockMvc.perform(post("/admin/realms/acme-studio/branding/theme-studio")
							.cookie(delegatedAdminSession)
							.with(csrf())
							.accept(MediaType.APPLICATION_JSON)
							.param("themeConfigJson", VALID_THEME_JSON)
							.param(paramName, "javascript:alert(1)"))
					.andExpect(status().isBadRequest())
					.andExpect(jsonPath("$.error").isNotEmpty());
		}

		this.realmBrandingService.clearCache();
		RealmBranding persisted = this.realmBrandingService.getOrDefaults(this.acmeRealm.id());
		assertThat(persisted.displayName()).isEqualTo("Acme Identity Cloud");
		assertThat(persisted.supportUrl()).isEqualTo("https://support.acme.test");
		assertThat(persisted.privacyUrl()).isEqualTo("https://acme.test/privacy");
		assertThat(persisted.termsUrl()).isEqualTo("https://acme.test/terms");
	}

	@Test
	void themeStudioGetRendersFullScreenStrictCspWorkspaceForSuperAdminAndDelegatedAdmin() throws Exception {
		Cookie superSession = loginMaster("studio-super");

		MvcResult studioResult = this.mockMvc.perform(get("/admin/realms/acme-studio/branding/theme-studio")
						.cookie(superSession))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andExpect(header().string("Content-Security-Policy", containsString("font-src 'self'")))
				.andExpect(content().string(containsString("id=\"branding-theme-studio\"")))
				.andExpect(content().string(not(containsString("id=\"sidebar\""))))
				.andExpect(content().string(containsString("src=\"/js/branding-studio.js?v=")))
				.andExpect(content().string(containsString("data-initial-theme=\"")))
				.andExpect(content().string(containsString("data-presets=\"")))
				.andExpect(content().string(containsString("data-fonts=\"")))
				.andExpect(content().string(containsString("data-studio-screen=\"login\"")))
				.andExpect(content().string(containsString("data-studio-screen=\"signup\"")))
				.andExpect(content().string(containsString("data-studio-screen=\"mfa\"")))
				.andExpect(content().string(containsString("data-studio-screen=\"passkey\"")))
				.andExpect(content().string(containsString("data-studio-screen=\"passwordless\"")))
				.andExpect(content().string(containsString("data-studio-screen=\"forgot-password\"")))
				.andExpect(content().string(containsString("data-studio-screen=\"consent\"")))
				.andExpect(content().string(containsString("data-studio-screen=\"device-code\"")))
				.andExpect(content().string(containsString("data-studio-preset-id=\"warden-dark\"")))
				.andExpect(content().string(containsString("data-studio-preset-id=\"warm-editorial\"")))
				.andExpect(content().string(containsString("data-read-only=\"false\"")))
				.andReturn();
		assertStrictStudioCspHtml(studioResult.getResponse().getContentAsString());

		// Delegated REALM_ADMIN for acme-studio can open acme-studio Theme Studio
		Cookie delegatedAdminSession = loginMaster("acme-admin");
		this.mockMvc.perform(get("/admin/realms/acme-studio/branding/theme-studio").cookie(delegatedAdminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"branding-theme-studio\"")))
				.andExpect(content().string(containsString("data-read-only=\"false\"")));

		// Delegated REALM_ADMIN is blocked (403) from unassigned realm & master realm
		this.mockMvc.perform(get("/admin/realms/beta-studio/branding/theme-studio").cookie(delegatedAdminSession))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(get("/admin/realms/master/branding/theme-studio").cookie(delegatedAdminSession))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(post("/admin/realms/beta-studio/branding/theme-studio")
						.cookie(delegatedAdminSession)
						.with(csrf())
						.accept(MediaType.APPLICATION_JSON)
						.param("themeConfigJson", VALID_THEME_JSON))
				.andExpect(status().isForbidden());

		// Delegated REALM_VIEWER can view read-only studio but cannot POST changes
		Cookie viewerSession = loginMaster("acme-viewer");
		this.mockMvc.perform(get("/admin/realms/acme-studio/branding/theme-studio").cookie(viewerSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data-read-only=\"true\"")))
				.andExpect(content().string(not(containsString("data-studio-save"))));
		this.mockMvc.perform(post("/admin/realms/acme-studio/branding/theme-studio")
						.cookie(viewerSession)
						.with(csrf())
						.accept(MediaType.APPLICATION_JSON)
						.param("themeConfigJson", VALID_THEME_JSON))
				.andExpect(status().isForbidden());
	}

	@Test
	void themeStudioPostPersistsValidThemeSynchronizesLegacyColumnsUpdatesThemeCssAndRejectsInvalidOrUnprotectedRequests() throws Exception {
		Cookie delegatedAdminSession = loginMaster("acme-admin");

		// Seed existing non-theme identity settings + text overrides to verify preservation
		BrandingTextOverrides existingText = BrandingTextOverrides.of(Map.of(
				"en", Map.of("login", Map.of("title", "Custom Welcome"))
		));
		this.realmBrandingService.save(this.acmeRealm.id(), new RealmBrandingUpdate(
				"Acme Preserved", null, null, null,
				null, null, null, null, null, null, null,
				"https://support.acme.test", "https://acme.test/privacy", "https://acme.test/terms", "Acme Footer",
				BrandingThemeConfig.empty(), existingText
		));

		// 1. CSRF protection rejects POST without CSRF token
		this.mockMvc.perform(post("/admin/realms/acme-studio/branding/theme-studio")
						.cookie(delegatedAdminSession)
						.accept(MediaType.APPLICATION_JSON)
						.param("themeConfigJson", VALID_THEME_JSON))
				.andExpect(status().isForbidden());
		assertThat(this.realmBrandingService.getOrDefaults(this.acmeRealm.id()).themeConfig().isEmpty()).isTrue();

		// 2. Valid POST with Accept: application/json (fetch flow) persists & returns 200 JSON
		this.mockMvc.perform(post("/admin/realms/acme-studio/branding/theme-studio")
						.cookie(delegatedAdminSession)
						.with(csrf())
						.accept(MediaType.APPLICATION_JSON)
						.param("themeConfigJson", VALID_THEME_JSON))
				.andExpect(status().isOk())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
				.andExpect(jsonPath("$.status").value("saved"))
				.andExpect(jsonPath("$.themeConfig.colors.primaryButton").value("#4f46e5"))
				.andExpect(jsonPath("$.themeConfig.fonts.fontFamily").value("LORA"))
				.andExpect(jsonPath("$.themeConfig.page.pageLayout").value("RIGHT"));

		// Verify PostgreSQL persistence, legacy sync, and identity/text preservation
		this.realmBrandingService.clearCache();
		RealmBranding saved = this.realmBrandingService.getOrDefaults(this.acmeRealm.id());
		assertThat(saved.displayName()).isEqualTo("Acme Preserved");
		assertThat(saved.supportUrl()).isEqualTo("https://support.acme.test");
		assertThat(saved.footerText()).isEqualTo("Acme Footer");
		assertThat(saved.textOverrides()).isEqualTo(existingText);
		assertThat(saved.primaryColorLight()).isEqualTo("#4f46e5");
		assertThat(saved.primaryColorDark()).isEqualTo("#4f46e5");
		assertThat(saved.pageBgLight()).isEqualTo("#eef2ff");
		assertThat(saved.cardBgLight()).isEqualTo("#ffffff");
		assertThat(saved.logoUrl()).isEqualTo("https://cdn.acme.test/studio-logo.svg");
		assertThat(saved.faviconUrl()).isEqualTo("https://cdn.acme.test/studio-fav.ico");
		assertThat(saved.borderRadius()).isEqualTo("xl");
		assertThat(saved.themeConfig().fonts().fontFamily()).isEqualTo(BrandingFontFamily.LORA);
		assertThat(saved.themeConfig().borders().buttonsStyle()).isEqualTo(ShapeStyle.PILL);
		assertThat(saved.themeConfig().widget().socialButtonsLayout()).isEqualTo(SocialButtonsLayout.TOP);
		assertThat(saved.themeConfig().page().pageLayout()).isEqualTo(PageLayout.RIGHT);

		// Verify /realms/acme-studio/branding/theme.css reflects published theme and beta-studio remains isolated
		this.mockMvc.perform(get("/realms/acme-studio/branding/theme.css"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("--wb-primary: #4f46e5;")))
				.andExpect(content().string(containsString("--wb-btn-radius: 9999px;")))
				.andExpect(content().string(containsString("--wb-logo-height: 56px;")))
				.andExpect(content().string(containsString("font-family: \"Lora\";")))
				.andExpect(content().string(containsString("--wb-page-bg-image: url(\"https://cdn.acme.test/studio-bg.jpg\");")));

		this.mockMvc.perform(get("/realms/beta-studio/branding/theme.css"))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("#4f46e5"))))
				.andExpect(content().string(not(containsString("Lora"))));

		// Audit log recorded
		List<AuditLog> events = this.auditLogService.findPageByRealm(
				this.acmeRealm.id(), AuditAction.REALM_BRANDING_UPDATED.name(), 0, 10).items();
		assertThat(events).hasSize(1);
		assertThat(events.getFirst().actorUsername()).isEqualTo("acme-admin");

		// 3. Invalid hex color rejected cleanly with 400 (no persistence)
		String invalidHexJson = VALID_THEME_JSON.replace("#4f46e5", "#fff; } body { display:none }");
		this.mockMvc.perform(post("/admin/realms/acme-studio/branding/theme-studio")
						.cookie(delegatedAdminSession)
						.with(csrf())
						.accept(MediaType.APPLICATION_JSON)
						.param("themeConfigJson", invalidHexJson))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").isNotEmpty());

		// 4. javascript: logo URL rejected cleanly with 400 (no persistence)
		String xssLogoJson = VALID_THEME_JSON.replace("https://cdn.acme.test/studio-logo.svg", "javascript:alert(1)");
		this.mockMvc.perform(post("/admin/realms/acme-studio/branding/theme-studio")
						.cookie(delegatedAdminSession)
						.with(csrf())
						.accept(MediaType.APPLICATION_JSON)
						.param("themeConfigJson", xssLogoJson))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").isNotEmpty());

		// 5. Non-https background image URL rejected cleanly with 400 (HTML form fallback also returns 400)
		String httpBgJson = VALID_THEME_JSON.replace("https://cdn.acme.test/studio-bg.jpg", "http://insecure.test/bg.jpg");
		this.mockMvc.perform(post("/admin/realms/acme-studio/branding/theme-studio")
						.cookie(delegatedAdminSession)
						.with(csrf())
						.param("themeConfigJson", httpBgJson))
				.andExpect(status().isBadRequest())
				.andExpect(content().string(containsString("data-variant=\"destructive\"")));

		// Existing saved record remained untouched after all invalid submissions
		this.realmBrandingService.clearCache();
		RealmBranding stillValid = this.realmBrandingService.getOrDefaults(this.acmeRealm.id());
		assertThat(stillValid.themeConfig().colors().primaryButton()).isEqualTo("#4f46e5");
		assertThat(stillValid.logoUrl()).isEqualTo("https://cdn.acme.test/studio-logo.svg");

		// 6. Progressive HTML form submit (no Accept: application/json) redirects cleanly
		String interThemeJson = VALID_THEME_JSON.replace("\"LORA\"", "\"INTER\"");
		this.mockMvc.perform(post("/admin/realms/acme-studio/branding/theme-studio")
						.cookie(delegatedAdminSession)
						.with(csrf())
						.param("themeConfigJson", interThemeJson))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/acme-studio/branding/theme-studio"));

		this.realmBrandingService.clearCache();
		assertThat(this.realmBrandingService.getOrDefaults(this.acmeRealm.id()).themeConfig().fonts().fontFamily())
				.isEqualTo(BrandingFontFamily.INTER);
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
