package com.yigitucun.warden.branding;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.application.RealmBrandingUpdate;
import com.yigitucun.warden.branding.domain.BrandingFontFamily;
import com.yigitucun.warden.branding.domain.BrandingTextOverrides;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Borders;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Colors;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Fonts;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.LinkStyle;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.LogoPosition;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Page;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.PageLayout;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.ShapeStyle;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.SocialButtonsLayout;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.TextAlignment;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Widget;
import com.yigitucun.warden.branding.domain.BrandingThemePresets;
import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realmconfig.application.RealmExportFormat;
import com.yigitucun.warden.realmconfig.application.RealmExportService;
import com.yigitucun.warden.realmconfig.application.RealmImportService;
import com.yigitucun.warden.realmconfig.application.RealmImportStrategy;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class UniversalLoginBrandingIntegrationTest extends AbstractIntegrationTest {

	private static final Pattern INLINE_SCRIPT_PATTERN = Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_STYLE_TAG_PATTERN = Pattern.compile("<style\\b", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_EVENT_HANDLER_PATTERN = Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private RealmBrandingService realmBrandingService;

	@Autowired
	private OAuth2ClientService oauth2ClientService;

	@Autowired
	private IdentityProviderService identityProviderService;

	@Autowired
	private OrganizationService organizationService;

	@Autowired
	private RealmExportService realmExportService;

	@Autowired
	private RealmImportService realmImportService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm betaRealm;
	private OAuth2ClientWithSecret masterAdminClient;

	@BeforeEach
	void setUp() {
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		this.acmeRealm = this.realmService.create("acme-theme", "Acme Theme Corp");
		this.betaRealm = this.realmService.create("beta-theme", "Beta Theme Inc");
		this.masterAdminClient = this.oauth2ClientService.createWithSecret(
				this.masterRealm.id(),
				"theme-test-admin-client",
				new OAuth2ClientSettings(
						"Theme Test Admin",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of(AdminApiScopes.READ, AdminApiScopes.WRITE),
						false, false, false, 900, 3600
				),
				"Theme-Admin-Secret-123!"
		);
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
		this.jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.oauth2ClientService.findAllByRealm(realm.id())
						.forEach(c -> this.oauth2ClientService.delete(realm.id(), c.id()));
				this.realmService.delete(realm.id());
			}
		}
		this.oauth2ClientService.findByClientId(this.masterRealm.id(), "theme-test-admin-client")
				.ifPresent(c -> this.oauth2ClientService.delete(this.masterRealm.id(), c.id()));
	}

	@Test
	void persistsThemeConfigAndTextOverridesSynchronizesLegacyColumnsAndRendersThemeCss() throws Exception {
		BrandingThemeConfig customTheme = new BrandingThemeConfig(
				new Colors(
						"#4f46e5", "#ffffff", "#e2e8f0", "#1e293b",
						"#4f46e5", "#eef2ff", "#4338ca", "#0f172a", "#475569",
						"#ffffff", "#ffffff", "#cbd5e1", "#0f172a", "#f1f5f9", "#eef2ff"
				),
				new Fonts(BrandingFontFamily.LORA, 16, 150, true, 88, false, 88, false, 100, true, 100, false, 88, true, LinkStyle.UNDERLINED),
				new Borders(1, ShapeStyle.PILL, 8, 1, ShapeStyle.ROUNDED, 8, 16, 1, true),
				new Widget(LogoPosition.RIGHT, "https://cdn.acme.test/studio-logo.svg", 52, TextAlignment.LEFT, SocialButtonsLayout.TOP),
				new Page("https://cdn.acme.test/studio-fav.ico", PageLayout.LEFT, "#eef2ff", "https://cdn.acme.test/studio-bg.jpg")
		);
		BrandingTextOverrides customText = BrandingTextOverrides.of(Map.of(
				"en", Map.of(
						"login", Map.of(
								"pageTitle", "Portal - ${realmName}",
								"title", "Welcome to ${realmName} <script>alert(1)</script>",
								"description", "Sign in with your ${realmName} credentials.",
								"buttonText", "Enter Workspace",
								"separatorText", "Or use SSO",
								"federatedConnectionButtonText", "SSO with ${connectionName}",
								"forgotPasswordText", "Recover access?",
								"footerText", "Need an account?",
								"footerLinkText", "Request access"
						),
						"signup", Map.of(
								"title", "Join ${realmName}",
								"buttonText", "Complete Signup"
						),
						"forgot-password", Map.of(
								"title", "Reset ${realmName} Access",
								"buttonText", "Email Recovery Link"
						)
				)
		));

		RealmBranding saved = this.realmBrandingService.save(this.acmeRealm.id(), new RealmBrandingUpdate(
				"Acme Studio", null, null, null,
				null, null, null, null, null, null, null,
				"https://support.acme.test", null, null, null,
				customTheme, customText
		));

		// Legacy columns synchronized cleanly
		assertThat(saved.primaryColorLight()).isEqualTo("#4f46e5");
		assertThat(saved.primaryColorDark()).isEqualTo("#4f46e5");
		assertThat(saved.pageBgLight()).isEqualTo("#eef2ff");
		assertThat(saved.cardBgLight()).isEqualTo("#ffffff");
		assertThat(saved.logoUrl()).isEqualTo("https://cdn.acme.test/studio-logo.svg");
		assertThat(saved.faviconUrl()).isEqualTo("https://cdn.acme.test/studio-fav.ico");
		assertThat(saved.borderRadius()).isEqualTo("xl");

		// Round-trip from PostgreSQL (bypass cache)
		this.realmBrandingService.clearCache();
		RealmBranding reloaded = this.realmBrandingService.getOrDefaults(this.acmeRealm.id());
		assertThat(reloaded.themeConfig()).isEqualTo(customTheme);
		assertThat(reloaded.textOverrides()).isEqualTo(customText);

		// /realms/{realm}/branding/theme.css serves --wb-* tokens + ONLY Lora @font-face with ETag & nosniff
		MvcResult cssResult = this.mockMvc.perform(get("/realms/acme-theme/branding/theme.css"))
				.andExpect(status().isOk())
				.andExpect(content().contentType("text/css; charset=UTF-8"))
				.andExpect(header().string("X-Content-Type-Options", "nosniff"))
				.andExpect(header().string("Cache-Control", containsString("max-age=60")))
				.andExpect(header().exists("ETag"))
				.andExpect(content().string(containsString("font-family: \"Lora\";")))
				.andExpect(content().string(containsString("/fonts/lora-latin.woff2")))
				.andExpect(content().string(containsString("/fonts/lora-latin-ext.woff2")))
				.andExpect(content().string(not(containsString("/fonts/inter-"))))
				.andExpect(content().string(not(containsString("/fonts/geist"))))
				.andExpect(content().string(containsString("--wb-primary: #4f46e5;")))
				.andExpect(content().string(containsString("--wb-page-foreground: #09090b;")))
				.andExpect(content().string(containsString("--wb-widget-border: #e4e4e7;")))
				.andExpect(content().string(containsString("--wb-divider: #e4e4e7;")))
				.andExpect(content().string(containsString("--wb-btn-radius: 9999px;")))
				.andExpect(content().string(containsString("--wb-logo-height: 52px;")))
				.andExpect(content().string(containsString("--wb-page-bg-image: url(\"https://cdn.acme.test/studio-bg.jpg\");")))
				.andReturn();

		String etag = cssResult.getResponse().getHeader("ETag");
		this.mockMvc.perform(get("/realms/acme-theme/branding/theme.css").header("If-None-Match", etag))
				.andExpect(status().isNotModified());

		// Other realm remains isolated with default theme (not Lora)
		this.mockMvc.perform(get("/realms/beta-theme/branding/theme.css"))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("Lora"))))
				.andExpect(content().string(not(containsString("#4f46e5"))));

		// Enable registration, password reset, and an IdP to verify live auth screens
		this.realmService.updateSelfServiceSettings(this.acmeRealm.id(), true, false, true);
		this.identityProviderService.create(
				this.acmeRealm.id(), IdentityProviderType.GOOGLE, "Google", true,
				"client-id", "client-secret", null, true
		);

		MvcResult loginResult = this.mockMvc.perform(get("/realms/acme-theme/login"))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andExpect(header().string("Content-Security-Policy", containsString("font-src 'self'")))
				.andExpect(header().string("Content-Security-Policy", containsString("img-src 'self' data: https:")))
				.andExpect(content().string(containsString("href=\"/realms/acme-theme/branding/theme.css?v=")))
				.andExpect(content().string(containsString("data-captcha-theme=\"light\"")))
				.andExpect(content().string(containsString("data-page-layout=\"left\"")))
				.andExpect(content().string(containsString("data-logo-position=\"right\"")))
				.andExpect(content().string(containsString("data-header-align=\"left\"")))
				.andExpect(content().string(containsString("data-social-layout=\"top\"")))
				.andExpect(content().string(containsString("wb-auth-locale")))
				.andExpect(content().string(containsString("wb-auth-title")))
				.andExpect(content().string(containsString("wb-auth-divider")))
				.andExpect(content().string(containsString("wb-auth-secondary-btn")))
				.andExpect(content().string(containsString("href=\"/realms/acme-theme/forgot-password\"")))
				.andExpect(content().string(containsString("class=\"wb-auth-link")))
				.andExpect(content().string(containsString("<title>Portal - Acme Studio</title>")))
				.andExpect(content().string(containsString("Welcome to Acme Studio &lt;script&gt;alert(1)&lt;/script&gt;")))
				.andExpect(content().string(not(containsString("<script>alert(1)</script>"))))
				.andExpect(content().string(containsString("Enter Workspace")))
				.andExpect(content().string(containsString("Or use SSO")))
				.andExpect(content().string(containsString("SSO with Google")))
				.andExpect(content().string(containsString("Recover access?")))
				.andExpect(content().string(containsString("Need an account?")))
				.andExpect(content().string(containsString("Request access")))
				.andReturn();
		assertStrictCspHtml(loginResult.getResponse().getContentAsString());

		// Logged-out status banner uses explicit success alert variant (immune to html.dark)
		this.mockMvc.perform(get("/realms/acme-theme/login").param("logout", ""))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("role=\"status\" class=\"alert\" data-variant=\"success\"")));

		// Register and forgot-password screens also render overrides + data attributes + theme stylesheet
		MvcResult registerResult = this.mockMvc.perform(get("/realms/acme-theme/register"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("href=\"/realms/acme-theme/branding/theme.css?v=")))
				.andExpect(content().string(containsString("data-page-layout=\"left\"")))
				.andExpect(content().string(containsString("Join Acme Studio")))
				.andExpect(content().string(containsString("Complete Signup")))
				.andReturn();
		assertStrictCspHtml(registerResult.getResponse().getContentAsString());

		MvcResult forgotResult = this.mockMvc.perform(get("/realms/acme-theme/forgot-password"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Reset Acme Studio Access")))
				.andExpect(content().string(containsString("Email Recovery Link")))
				.andReturn();
		assertStrictCspHtml(forgotResult.getResponse().getContentAsString());

		// Switch font to SYSTEM -> zero @font-face rules emitted
		BrandingThemeConfig systemOnly = new BrandingThemeConfig(
				null,
				new Fonts(BrandingFontFamily.SYSTEM, null, null, null, null, null, null, null, null, null, null, null, null, null, null),
				null, null, null
		);
		this.realmBrandingService.save(this.acmeRealm.id(), new RealmBrandingUpdate(
				"Acme Studio", null, null, null,
				null, null, null, null, null, null, null,
				null, null, null, null, systemOnly, BrandingTextOverrides.empty()
		));
		this.mockMvc.perform(get("/realms/acme-theme/branding/theme.css"))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("@font-face"))))
				.andExpect(content().string(containsString("--wb-font-family: ui-sans-serif")));
	}

	@Test
	void organizationBrandingOverridesWbThemeTokensAndLogo() throws Exception {
		Organization org = this.organizationService.create(this.acmeRealm.id(), "globex", "Globex Corp");
		this.organizationService.updateBranding(
				this.acmeRealm.id(), org.id(),
				"https://cdn.globex.test/logo.png",
				"#047857",
				"#ecfdf5"
		);

		this.mockMvc.perform(get("/realms/acme-theme/organizations/" + org.publicId() + "/branding.css"))
				.andExpect(status().isOk())
				.andExpect(content().contentType("text/css; charset=UTF-8"))
				.andExpect(content().string(containsString("--primary: #047857;")))
				.andExpect(content().string(containsString("--wb-primary: #047857;")))
				.andExpect(content().string(containsString("--wb-primary-label: #ffffff;")))
				.andExpect(content().string(containsString("--wb-page-bg: #ecfdf5;")))
				.andExpect(content().string(containsString("--wb-page-bg-image: none;")));

		// Create a B2B client + assign org and verify stylesheet ordering on login with org context
		var createdClient = this.oauth2ClientService.create(this.acmeRealm.id(), "globex-app", new OAuth2ClientSettings(
				"Globex App",
				List.of(OAuth2ClientService.AUTH_METHOD_NONE),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
				List.of("https://app.globex.test/cb"),
				List.of(),
				List.of("openid"),
				true, false, false, 900, 3600,
				OAuth2ApplicationType.SPA, true, null, List.of(), null, null, null, null, null,
				null, null, null, null, ClientLoginExperience.BOTH, false, false, null, false
		));
		var client = createdClient.client();
		this.organizationService.addApplication(this.acmeRealm.id(), org.id(), client.id());

		// Discover organization via /login/organization so pending org context is active on /login
		MvcResult discoveryResult = this.mockMvc.perform(post("/realms/acme-theme/login/organization")
						.with(csrf())
						.param("identifier", "globex"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = discoveryResult.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();

		MvcResult orgLogin = this.mockMvc.perform(get("/realms/acme-theme/login")
						.cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("src=\"https://cdn.globex.test/logo.png\"")))
				.andReturn();

		String html = orgLogin.getResponse().getContentAsString();
		int themeCssIdx = html.indexOf("/realms/acme-theme/branding/theme.css");
		int orgCssIdx = html.indexOf("/realms/acme-theme/organizations/" + org.publicId() + "/branding.css");
		assertThat(themeCssIdx).isGreaterThan(-1);
		assertThat(orgCssIdx).isGreaterThan(themeCssIdx);
	}

	@Test
	void servesAllBundledWoff2FontsWithImmutableCacheControlAndValidMagicHeader() throws Exception {
		for (BrandingFontFamily family : BrandingFontFamily.values()) {
			for (String path : family.fontPaths()) {
				MvcResult result = this.mockMvc.perform(get(path))
						.andExpect(status().isOk())
						.andExpect(header().string(HttpHeaders.CACHE_CONTROL, "public, max-age=31536000, immutable"))
						.andExpect(header().string("X-Content-Type-Options", "nosniff"))
						.andReturn();
				byte[] bytes = result.getResponse().getContentAsByteArray();
				assertThat(bytes.length).as("Font %s must be non-empty", path).isGreaterThan(1000);
				// WOFF2 binary signature is ASCII "wOF2"
				assertThat(new String(bytes, 0, 4, StandardCharsets.US_ASCII))
						.as("Font %s must have valid WOFF2 header", path)
						.isEqualTo("wOF2");
			}
		}
	}

	@Test
	void adminBrandingApiAndRealmExportImportRoundTripThemeConfigAndTextOverrides() throws Exception {
		String token = obtainMasterAdminToken();

		// Metadata endpoint exposes presets & font catalog
		this.mockMvc.perform(get("/api/v1/realms/acme-theme/branding/metadata")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.presets", hasSize(5)))
				.andExpect(jsonPath("$.fonts", hasSize(11)))
				.andExpect(jsonPath("$.presets[0].id").value("warden-dark"))
				.andExpect(jsonPath("$.allowedTemplateVariables", hasSize(4)));

		// PUT themeConfig + textOverrides via Admin REST API
		String payload = """
				{
				  "displayName": "Acme API",
				  "themeConfig": {
				    "colors": {
				      "primaryButton": "#7c2d12",
				      "primaryButtonLabel": "#fffbeb",
				      "pageBackground": "#f5f0e8"
				    },
				    "fonts": {
				      "fontFamily": "LORA",
				      "referenceTextSizePx": 16,
				      "titleSizePct": 160,
				      "linksStyle": "UNDERLINED"
				    },
				    "borders": {
				      "buttonsStyle": "PILL",
				      "widgetCornerRadiusPx": 12,
				      "showWidgetShadow": false
				    },
				    "widget": {
				      "logoPosition": "LEFT",
				      "logoHeightPx": 44,
				      "headerTextAlignment": "LEFT",
				      "socialButtonsLayout": "TOP"
				    },
				    "page": {
				      "pageLayout": "RIGHT",
				      "backgroundColor": "#f5f0e8"
				    }
				  },
				  "textOverrides": {
				    "en": {
				      "login": {
				        "title": "Welcome ${realmName}",
				        "buttonText": "Go"
				      }
				    },
				    "tr": {
				      "login": {
				        "title": "Hoş geldiniz ${realmName}"
				      }
				    }
				  }
				}
				""";

		this.mockMvc.perform(put("/api/v1/realms/acme-theme/branding")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
						.contentType(MediaType.APPLICATION_JSON)
						.content(payload))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.customized").value(true))
				.andExpect(jsonPath("$.primaryColorLight").value("#7c2d12"))
				.andExpect(jsonPath("$.themeConfig.fonts.fontFamily").value("LORA"))
				.andExpect(jsonPath("$.themeConfig.widget.socialButtonsLayout").value("TOP"))
				.andExpect(jsonPath("$.effectiveTheme.page.pageLayout").value("RIGHT"))
				.andExpect(jsonPath("$.textOverrides.en.login.title").value("Welcome ${realmName}"))
				.andExpect(jsonPath("$.textOverrides.tr.login.title").value("Hoş geldiniz ${realmName}"));

		// Invalid CSS injection payload rejected with 400
		this.mockMvc.perform(put("/api/v1/realms/acme-theme/branding")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "themeConfig": {
								    "colors": { "primaryButton": "#fff; } body { display:none }" }
								  }
								}
								"""))
				.andExpect(status().isBadRequest());

		// Realm Export/Import round-trip (JSON & YAML) preserves themeConfig and textOverrides
		for (RealmExportFormat format : RealmExportFormat.values()) {
			String exported = this.realmExportService.export(this.acmeRealm.id(), format);
			String targetSlug = "imported-" + format.key();
			String rewritten = exported.replace("acme-theme", targetSlug);

			this.realmImportService.importConfig(rewritten, format, RealmImportStrategy.CREATE_ONLY);
			Realm importedRealm = this.realmService.getByName(targetSlug);
			this.realmBrandingService.clearCache();
			RealmBranding importedBranding = this.realmBrandingService.getOrDefaults(importedRealm.id());

			assertThat(importedBranding.themeConfig().fonts().fontFamily()).isEqualTo(BrandingFontFamily.LORA);
			assertThat(importedBranding.themeConfig().colors().primaryButton()).isEqualTo("#7c2d12");
			assertThat(importedBranding.themeConfig().widget().socialButtonsLayout()).isEqualTo(SocialButtonsLayout.TOP);
			assertThat(importedBranding.themeConfig().page().pageLayout()).isEqualTo(PageLayout.RIGHT);
			assertThat(importedBranding.textOverrides().locales().get("en").get("login").get("title"))
					.isEqualTo("Welcome ${realmName}");
			assertThat(importedBranding.textOverrides().locales().get("tr").get("login").get("title"))
					.isEqualTo("Hoş geldiniz ${realmName}");
		}

		// Import rejects invalid backgroundImageUrl
		String invalidImport = """
				{
				  "formatVersion": 1,
				  "realm": {
				    "slug": "bad-branding-import",
				    "displayName": "Bad Branding",
				    "branding": {
				      "themeConfig": {
				        "page": {
				          "backgroundImageUrl": "javascript:alert(1)"
				        }
				      }
				    }
				  }
				}
				""";
		assertThatThrownBy(() -> this.realmImportService.importConfig(
				invalidImport, RealmExportFormat.JSON, RealmImportStrategy.CREATE_ONLY))
				.isInstanceOf(IllegalArgumentException.class);
	}

	private String obtainMasterAdminToken() throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/master/oauth2/token")
						.with(httpBasic(this.masterAdminClient.client().clientId(), this.masterAdminClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ + " " + AdminApiScopes.WRITE))
				.andExpect(status().isOk())
				.andReturn();
		JsonNode json = JSON_MAPPER.readTree(result.getResponse().getContentAsString());
		return json.get("access_token").asString();
	}

	private static void assertStrictCspHtml(String html) {
		assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find()).isFalse();
		assertThat(INLINE_STYLE_TAG_PATTERN.matcher(html).find()).isFalse();
		assertThat(INLINE_EVENT_HANDLER_PATTERN.matcher(html).find()).isFalse();
	}

}
