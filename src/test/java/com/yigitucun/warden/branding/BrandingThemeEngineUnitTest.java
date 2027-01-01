package com.yigitucun.warden.branding;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.branding.application.BrandingTextResolver;
import com.yigitucun.warden.branding.application.BrandingThemeCssRenderer;
import com.yigitucun.warden.branding.domain.BrandingFontFamily;
import com.yigitucun.warden.branding.domain.BrandingJsonCodec;
import com.yigitucun.warden.branding.domain.BrandingTextOverrides;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Borders;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig.CaptchaWidgetTheme;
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
import com.yigitucun.warden.realmconfig.application.RealmConfigCodec;
import com.yigitucun.warden.realmconfig.application.RealmConfigDocument;
import com.yigitucun.warden.realmconfig.application.RealmExportFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.context.support.StaticMessageSource;
import org.springframework.core.io.ClassPathResource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class BrandingThemeEngineUnitTest {

	private final BrandingThemeCssRenderer cssRenderer = new BrandingThemeCssRenderer();

	@ParameterizedTest
	@ValueSource(strings = {
			"#fff",
			"#12345",
			"#1234567",
			"#gggggg",
			"rgb(0,0,0)",
			"#2563eb; } body { display: none; }",
			"#2563eb\n--wb-page-bg: red"
	})
	void rejectsInvalidThemeHexColorsAndCssInjection(String badHex) {
		BrandingThemeConfig badColors = new BrandingThemeConfig(
				new Colors(badHex, null, null, null, null, null, null, null, null, null, null, null, null, null, null),
				null, null, null, null
		);
		assertThatThrownBy(() -> BrandingThemeConfig.validateAndNormalize(badColors))
				.isInstanceOf(IllegalArgumentException.class);

		BrandingThemeConfig badPageBg = new BrandingThemeConfig(
				null, null, null, null,
				new Page(null, null, badHex, null)
		);
		assertThatThrownBy(() -> BrandingThemeConfig.validateAndNormalize(badPageBg))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"javascript:alert(1)",
			"JAVASCRIPT:alert(1)",
			"data:image/svg+xml,<svg/>",
			"http://insecure.test/bg.png",
			"//evil.test/bg.png",
			"https://cdn.test/bg.png\" ); body { color: red; }",
			"https://cdn.test/bg.png');--",
			"https://cdn.test/bg(1).png",
			"https://cdn.test/bg.png\nX-Inject: 1",
			"https://user:pass@cdn.test/bg.png",
			"https://cdn.test/bg.png;background:red"
	})
	void rejectsUnsafeThemeUrls(String badUrl) {
		BrandingThemeConfig badLogo = new BrandingThemeConfig(
				null, null, null,
				new Widget(null, badUrl, null, null, null),
				null
		);
		assertThatThrownBy(() -> BrandingThemeConfig.validateAndNormalize(badLogo))
				.isInstanceOf(IllegalArgumentException.class);

		BrandingThemeConfig badFavicon = new BrandingThemeConfig(
				null, null, null, null,
				new Page(badUrl, null, null, null)
		);
		assertThatThrownBy(() -> BrandingThemeConfig.validateAndNormalize(badFavicon))
				.isInstanceOf(IllegalArgumentException.class);

		BrandingThemeConfig badBgImage = new BrandingThemeConfig(
				null, null, null, null,
				new Page(null, null, null, badUrl)
		);
		assertThatThrownBy(() -> BrandingThemeConfig.validateAndNormalize(badBgImage))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void rejectsRelativeBackgroundImageUrlAndOutOfRangeNumericBounds() {
		BrandingThemeConfig relativeBg = new BrandingThemeConfig(
				null, null, null, null,
				new Page(null, null, null, "/images/bg.png")
		);
		assertThatThrownBy(() -> BrandingThemeConfig.validateAndNormalize(relativeBg))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("https://");

		assertThatThrownBy(() -> BrandingThemeConfig.validateAndNormalize(new BrandingThemeConfig(
				null, new Fonts(null, 11, null, null, null, null, null, null, null, null, null, null, null, null, null),
				null, null, null
		))).isInstanceOf(IllegalArgumentException.class);

		assertThatThrownBy(() -> BrandingThemeConfig.validateAndNormalize(new BrandingThemeConfig(
				null, new Fonts(null, 21, null, null, null, null, null, null, null, null, null, null, null, null, null),
				null, null, null
		))).isInstanceOf(IllegalArgumentException.class);

		assertThatThrownBy(() -> BrandingThemeConfig.validateAndNormalize(new BrandingThemeConfig(
				null, new Fonts(null, null, 251, null, null, null, null, null, null, null, null, null, null, null, null),
				null, null, null
		))).isInstanceOf(IllegalArgumentException.class);

		assertThatThrownBy(() -> BrandingThemeConfig.validateAndNormalize(new BrandingThemeConfig(
				null, new Fonts(null, null, null, null, 74, null, null, null, null, null, null, null, null, null, null),
				null, null, null
		))).isInstanceOf(IllegalArgumentException.class);

		assertThatThrownBy(() -> BrandingThemeConfig.validateAndNormalize(new BrandingThemeConfig(
				null, new Fonts(null, null, null, null, null, null, 131, null, null, null, null, null, null, null, null),
				null, null, null
		))).isInstanceOf(IllegalArgumentException.class);

		assertThatThrownBy(() -> BrandingThemeConfig.validateAndNormalize(new BrandingThemeConfig(
				null, null, new Borders(5, null, null, null, null, null, null, null, null),
				null, null
		))).isInstanceOf(IllegalArgumentException.class);

		assertThatThrownBy(() -> BrandingThemeConfig.validateAndNormalize(new BrandingThemeConfig(
				null, null, new Borders(null, null, 33, null, null, null, null, null, null),
				null, null
		))).isInstanceOf(IllegalArgumentException.class);

		assertThatThrownBy(() -> BrandingThemeConfig.validateAndNormalize(new BrandingThemeConfig(
				null, null, null,
				new Widget(null, null, 19, null, null),
				null
		))).isInstanceOf(IllegalArgumentException.class);

		assertThatThrownBy(() -> BrandingThemeConfig.validateAndNormalize(new BrandingThemeConfig(
				null, null, null,
				new Widget(null, null, 121, null, null),
				null
		))).isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void curatedPresetsAreValidWcagReadableAndEveryBundledFontExistsOnClasspath() {
		assertThat(BrandingThemePresets.all())
				.extracting(BrandingThemePresets.ThemePreset::id)
				.containsExactly("warden-dark", "clean-light", "indigo-saas", "minimal-slate", "warm-editorial");
		assertThat(BrandingThemePresets.WARM_EDITORIAL.themeConfig().fonts().fontFamily())
				.isEqualTo(BrandingFontFamily.LORA);

		for (BrandingThemePresets.ThemePreset preset : BrandingThemePresets.all()) {
			BrandingThemeConfig validated = BrandingThemeConfig.validateAndNormalize(preset.themeConfig());
			assertThat(validated).isEqualTo(preset.themeConfig());

			Colors colors = validated.colors();
			assertThat(contrastRatio(colors.primaryButton(), colors.primaryButtonLabel()))
					.as("Preset %s primary CTA contrast", preset.id())
					.isGreaterThanOrEqualTo(4.5);
			assertThat(contrastRatio(colors.widgetBackground(), colors.headerText()))
					.as("Preset %s widget header text contrast", preset.id())
					.isGreaterThanOrEqualTo(7.0);
			assertThat(contrastRatio(colors.widgetBackground(), colors.bodyText()))
					.as("Preset %s widget body text contrast", preset.id())
					.isGreaterThanOrEqualTo(4.5);
		}

		for (BrandingFontFamily family : BrandingFontFamily.values()) {
			if (family == BrandingFontFamily.SYSTEM) {
				assertThat(family.isSelfHosted()).isFalse();
				assertThat(family.fontPaths()).isEmpty();
			}
			else {
				assertThat(family.isSelfHosted()).isTrue();
				assertThat(family.fontPaths()).isNotEmpty();
				for (String path : family.fontPaths()) {
					ClassPathResource resource = new ClassPathResource("static" + path);
					assertThat(resource.exists())
							.as("Bundled font resource %s for %s must exist", path, family)
							.isTrue();
				}
			}
		}
	}

	@Test
	void layersDefaultPresetLegacyColumnsExplicitThemeAndOrganizationOverrides() {
		UUID realmId = UUID.randomUUID();
		RealmBranding legacyOnly = new RealmBranding(
				realmId, "Legacy Corp", "https://cdn.legacy.test/logo.svg", null,
				"https://cdn.legacy.test/fav.ico",
				"#2563eb", "#60a5fa", "#f8fafc", "#0f172a", "#ffffff", "#1e293b", "sharp",
				null, null, null, null, null
		);
		BrandingThemeConfig fromLegacy = BrandingThemeConfig.resolveEffective(legacyOnly);
		assertThat(fromLegacy.colors().primaryButton()).isEqualTo("#60a5fa");
		assertThat(fromLegacy.colors().primaryButtonLabel()).isEqualTo("#0a0a0a");
		assertThat(fromLegacy.borders().buttonsStyle()).isEqualTo(ShapeStyle.SHARP);
		assertThat(fromLegacy.borders().widgetCornerRadiusPx()).isEqualTo(0);
		assertThat(fromLegacy.widget().logoUrl()).isEqualTo("https://cdn.legacy.test/logo.svg");
		assertThat(fromLegacy.page().faviconUrl()).isEqualTo("https://cdn.legacy.test/fav.ico");

		BrandingThemeConfig explicitTheme = new BrandingThemeConfig(
				new Colors("#4f46e5", "#ffffff", null, null, null, null, null, null, null, null, null, null, null, null, null),
				new Fonts(BrandingFontFamily.LORA, 18, 160, true, null, null, null, null, null, null, null, null, null, null, LinkStyle.UNDERLINED),
				new Borders(2, ShapeStyle.PILL, 12, null, null, null, 16, 2, false),
				new Widget(LogoPosition.LEFT, "https://cdn.theme.test/logo.png", 64, TextAlignment.LEFT, SocialButtonsLayout.TOP),
				new Page(null, PageLayout.RIGHT, "#eef2ff", "https://cdn.theme.test/bg.jpg")
		);
		RealmBranding layered = new RealmBranding(
				realmId, "Acme", "https://cdn.legacy.test/logo.svg", null,
				"https://cdn.legacy.test/fav.ico",
				"#2563eb", "#60a5fa", null, null, null, null, "sharp",
				null, null, null, null, explicitTheme, BrandingTextOverrides.empty(), null
		);

		BrandingThemeConfig resolved = BrandingThemeConfig.resolveEffective(layered);
		assertThat(resolved.colors().primaryButton()).isEqualTo("#4f46e5");
		assertThat(resolved.fonts().fontFamily()).isEqualTo(BrandingFontFamily.LORA);
		assertThat(resolved.borders().buttonsStyle()).isEqualTo(ShapeStyle.PILL);
		assertThat(resolved.widget().logoUrl()).isEqualTo("https://cdn.theme.test/logo.png");
		assertThat(resolved.page().faviconUrl()).isEqualTo("https://cdn.legacy.test/fav.ico");
		assertThat(resolved.page().backgroundImageUrl()).isEqualTo("https://cdn.theme.test/bg.jpg");

		BrandingThemeConfig withOrg = resolved.withOrganizationOverrides(
				"https://cdn.org.test/org-logo.svg", "#047857", "#ecfdf5");
		assertThat(withOrg.colors().primaryButton()).isEqualTo("#047857");
		assertThat(withOrg.colors().primaryButtonLabel()).isEqualTo("#ffffff");
		assertThat(withOrg.colors().pageBackground()).isEqualTo("#ecfdf5");
		assertThat(withOrg.page().backgroundColor()).isEqualTo("#ecfdf5");
		assertThat(withOrg.page().backgroundImageUrl()).isNull();
		assertThat(withOrg.widget().logoUrl()).isEqualTo("https://cdn.org.test/org-logo.svg");
	}

	@Test
	void rendersAllWbCssTokensAndOnlyActiveFontFace() {
		// SYSTEM font emits zero @font-face rules
		BrandingThemeConfig systemTheme = new BrandingThemeConfig(
				BrandingThemePresets.CLEAN_LIGHT.themeConfig().colors(),
				new Fonts(BrandingFontFamily.SYSTEM, 16, 150, true, 88, false, 88, false, 88, true, 88, false, 88, true, LinkStyle.UNDERLINED),
				new Borders(1, ShapeStyle.PILL, 8, 2, ShapeStyle.SHARP, 4, 16, 1, false),
				new Widget(LogoPosition.CENTER, null, 56, TextAlignment.CENTER, SocialButtonsLayout.TOP),
				new Page(null, PageLayout.LEFT, "#f8fafc", "https://cdn.acme.test/hero.webp")
		);
		String systemCss = this.cssRenderer.render(systemTheme);
		assertThat(systemCss)
				.doesNotContain("@font-face")
				.contains("--wb-color-scheme: light;")
				.contains("--wb-primary: #18181b;")
				.contains("--wb-primary-label: #ffffff;")
				.contains("--wb-secondary-border: #e4e4e7;")
				.contains("--wb-secondary-label: #18181b;")
				.contains("--wb-focus: #18181b;")
				.contains("--wb-hover: #f4f4f5;")
				.contains("--wb-link: #18181b;")
				.contains("--wb-header-text: #09090b;")
				.contains("--wb-body-text: #52525b;")
				.contains("--wb-widget-bg: #ffffff;")
				.contains("--wb-input-bg: #ffffff;")
				.contains("--wb-input-border: #d4d4d8;")
				.contains("--wb-input-text: #09090b;")
				.contains("--wb-input-label: #52525b;")
				.contains("--wb-icon: #52525b;")
				.contains("--wb-error: #d03c38;")
				.contains("--wb-success: #13a688;")
				.contains("--wb-readonly-bg: #f4f4f5;")
				.contains("--wb-page-bg: #f8fafc;")
				.contains("--wb-page-foreground: #09090b;")
				.contains("--wb-page-muted: #52525b;")
				.contains("--wb-widget-muted: #52525b;")
				.contains("--wb-widget-border: #e4e4e7;")
				.contains("--wb-divider: #e4e4e7;")
				.contains("--wb-page-bg-image: url(\"https://cdn.acme.test/hero.webp\");")
				.contains("--wb-font-family: ui-sans-serif, system-ui")
				.contains("--wb-font-size-base: 16px;")
				.contains("--wb-title-size: 24px;")
				.contains("--wb-title-weight: 600;")
				.contains("--wb-subtitle-size: 14.08px;")
				.contains("--wb-subtitle-weight: 400;")
				.contains("--wb-body-size: 14.08px;")
				.contains("--wb-body-weight: 400;")
				.contains("--wb-btn-size: 14.08px;")
				.contains("--wb-btn-weight: 600;")
				.contains("--wb-label-size: 14.08px;")
				.contains("--wb-label-weight: 500;")
				.contains("--wb-link-size: 14.08px;")
				.contains("--wb-link-weight: 600;")
				.contains("--wb-link-decoration: underline;")
				.contains("--wb-btn-border-width: 1px;")
				.contains("--wb-btn-radius: 9999px;")
				.contains("--wb-input-border-width: 2px;")
				.contains("--wb-input-radius: 0px;")
				.contains("--wb-widget-radius: 16px;")
				.contains("--wb-widget-border-width: 1px;")
				.contains("--wb-widget-shadow: none;")
				.contains("--wb-logo-height: 56px;");

		// GEIST dark preset skips duplicate @font-face and emits light foreground on dark pageBackground
		String geistCss = this.cssRenderer.render(BrandingThemePresets.WARDEN_DARK.themeConfig());
		assertThat(geistCss)
				.doesNotContain("@font-face")
				.contains("--wb-font-family: \"Geist\"")
				.contains("--wb-page-bg: #09090b;")
				.contains("--wb-page-foreground: #fafafa;")
				.contains("--wb-page-muted: #a1a1aa;")
				.contains("--wb-widget-border: #27272a;")
				.contains("--wb-divider: #27272a;")
				.contains("--wb-btn-size: 14.08px;")
				.contains("--wb-label-size: 14.08px;")
				.contains("--wb-title-weight: 600;");

		// LORA font emits ONLY Lora @font-face rules
		String loraCss = this.cssRenderer.render(BrandingThemePresets.WARM_EDITORIAL.themeConfig());
		assertThat(loraCss)
				.contains("@font-face")
				.contains("font-family: \"Lora\";")
				.contains("/fonts/lora-latin.woff2")
				.contains("/fonts/lora-latin-ext.woff2")
				.doesNotContain("/fonts/inter-")
				.doesNotContain("/fonts/geist")
				.doesNotContain("/fonts/outfit-");
	}

	@Test
	void textResolverSupportsLocaleFallbackStrictInterpolationAndRejectsExpressions() {
		StaticMessageSource messageSource = new StaticMessageSource();
		messageSource.addMessage("login.title", Locale.ENGLISH, "Sign in default");
		messageSource.addMessage("login.title", Locale.forLanguageTag("tr"), "Varsayilan giris");
		BrandingTextResolver resolver = new BrandingTextResolver(messageSource);

		BrandingTextOverrides overrides = BrandingTextOverrides.validateAndNormalize(BrandingTextOverrides.of(Map.of(
				"en", Map.of(
						"login", Map.of(
								"title", "Welcome to ${realmName} (${organizationName}) - ${clientName} / ${connectionName}",
								"description", "Literal ${T(java.lang.Runtime).getRuntime()} and #{7*7} and <b>HTML</b>"
						)
				),
				"tr", Map.of(
						"login", Map.of(
								"title", "${realmName} portalına hoş geldiniz"
						)
				)
		)));

		RealmBranding branding = new RealmBranding(
				UUID.randomUUID(), "Acme", null, null, null,
				null, null, null, null, null, null, null,
				null, null, null, null, BrandingThemeConfig.empty(), overrides, null
		);

		Map<String, String> vars = Map.of(
				"realmName", "Acme Corp",
				"organizationName", "Engineering",
				"clientName", "Portal",
				"connectionName", "Google"
		);

		assertThat(resolver.resolve(branding, Locale.ENGLISH, "login", "title", "login.title", vars))
				.isEqualTo("Welcome to Acme Corp (Engineering) - Portal / Google");
		assertThat(resolver.resolve(branding, Locale.forLanguageTag("tr-TR"), "login", "title", "login.title", vars))
				.isEqualTo("Acme Corp portalına hoş geldiniz");
		// Fallback to default language ("en") when Turkish override is absent for field
		assertThat(resolver.resolve(branding, Locale.forLanguageTag("tr"), "login", "description", "login.title", vars))
				.isEqualTo("Literal ${T(java.lang.Runtime).getRuntime()} and #{7*7} and <b>HTML</b>");
		// Fallback to MessageSource when no override exists in any language
		assertThat(resolver.resolve(branding, Locale.forLanguageTag("tr"), "signup", "title", "login.title", vars))
				.isEqualTo("Varsayilan giris");

		// Non-recursive substitution: value containing another placeholder is NOT re-expanded
		String nonRecursive = BrandingTextResolver.interpolate(
				"Realm: ${realmName}",
				Map.of("realmName", "${clientName}", "clientName", "SHOULD_NOT_EXPAND")
		);
		assertThat(nonRecursive).isEqualTo("Realm: ${clientName}");
	}

	@Test
	void textOverridesRejectInvalidScreensFieldsLocalesControlCharsAndOversizedPayloads() {
		assertThatThrownBy(() -> BrandingTextOverrides.validateAndNormalize(BrandingTextOverrides.of(
				Map.of("en", Map.of("unknown-screen", Map.of("title", "Hi")))
		))).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("screen");

		assertThatThrownBy(() -> BrandingTextOverrides.validateAndNormalize(BrandingTextOverrides.of(
				Map.of("en", Map.of("login", Map.of("unknownField", "Hi")))
		))).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("field");

		assertThatThrownBy(() -> BrandingTextOverrides.validateAndNormalize(BrandingTextOverrides.of(
				Map.of("english!!", Map.of("login", Map.of("title", "Hi")))
		))).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("locale");

		assertThatThrownBy(() -> BrandingTextOverrides.validateAndNormalize(BrandingTextOverrides.of(
				Map.of("en", Map.of("login", Map.of("title", "a".repeat(BrandingTextOverrides.MAX_VALUE_LENGTH + 1))))
		))).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("500");

		assertThatThrownBy(() -> BrandingTextOverrides.validateAndNormalize(BrandingTextOverrides.of(
				Map.of("en", Map.of("login", Map.of("title", "Line1\nLine2")))
		))).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("control");

		// Exceed 64 KB total payload
		Map<String, Map<String, Map<String, String>>> huge = new LinkedHashMap<>();
		String chunk = "x".repeat(480);
		for (int l = 0; l < 18; l++) {
			String loc = "aa-" + String.format("%02d", l);
			Map<String, Map<String, String>> screens = new LinkedHashMap<>();
			for (String screen : List.of("login", "signup", "mfa", "consent")) {
				Map<String, String> fields = new LinkedHashMap<>();
				for (String field : List.of("title", "description", "buttonText")) {
					fields.put(field, chunk);
				}
				screens.put(screen, fields);
			}
			huge.put(loc, screens);
		}
		assertThatThrownBy(() -> BrandingTextOverrides.validateAndNormalize(BrandingTextOverrides.of(huge)))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("maximum size");
	}

	@Test
	void studioScreenFieldsStayWithinAllowlistAndStrictParserValidatesTypes() {
		assertThat(BrandingTextOverrides.STUDIO_SCREENS).hasSize(8);
		assertThat(BrandingTextOverrides.STUDIO_SCREEN_FIELDS.keySet())
				.containsExactlyElementsOf(BrandingTextOverrides.STUDIO_SCREENS);
		BrandingTextOverrides.STUDIO_SCREEN_FIELDS.forEach((screen, fields) -> {
			assertThat(BrandingTextOverrides.ALLOWED_SCREENS).contains(screen);
			assertThat(fields).isNotEmpty();
			assertThat(BrandingTextOverrides.ALLOWED_FIELDS).containsAll(fields);
		});

		BrandingTextOverrides parsed = BrandingJsonCodec.parseStrictTextOverrides("""
				{
				  "en": {
				    "login": { "title": "Welcome ${realmName}", "buttonText": "Go" },
				    "signup": { "buttonText": "Join" }
				  },
				  "tr": {
				    "login": { "title": "Hoş geldiniz" }
				  }
				}
				""");
		assertThat(parsed.totalOverrideCount()).isEqualTo(4);
		assertThat(parsed.countForLocale("en")).isEqualTo(3);
		assertThat(parsed.countForLocale("tr")).isEqualTo(1);
		assertThat(parsed.countForLocale("de")).isZero();

		assertThat(BrandingJsonCodec.parseStrictTextOverrides("{}").isEmpty()).isTrue();

		assertThatThrownBy(() -> BrandingJsonCodec.parseStrictTextOverrides(""))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> BrandingJsonCodec.parseStrictTextOverrides("[]"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> BrandingJsonCodec.parseStrictTextOverrides("{\"en\": \"invalid\"}"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> BrandingJsonCodec.parseStrictTextOverrides("{\"en\": {\"login\": {\"title\": 123}}}"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> BrandingJsonCodec.parseStrictTextOverrides("{\"en\": {\"bad-screen\": {\"title\": \"x\"}}}"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> BrandingJsonCodec.parseStrictTextOverrides("{\"en\": {\"login\": {\"badField\": \"x\"}}}"))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void brandingThemeAndTextOverridesRoundTripThroughJsonAndYamlCodecs() {
		BrandingThemeConfig theme = BrandingThemePresets.INDIGO_SAAS.themeConfig();
		BrandingTextOverrides overrides = BrandingTextOverrides.validateAndNormalize(BrandingTextOverrides.of(Map.of(
				"en", Map.of("login", Map.of("title", "Sign in to ${realmName}", "buttonText", "Enter")),
				"tr", Map.of("login", Map.of("title", "${realmName} Giriş"))
		)));

		String themeJson = BrandingJsonCodec.themeConfigToJson(theme);
		assertThat(BrandingJsonCodec.themeConfigFromJson(themeJson)).isEqualTo(theme);

		String textJson = BrandingJsonCodec.textOverridesToJson(overrides);
		assertThat(BrandingJsonCodec.textOverridesFromJson(textJson)).isEqualTo(overrides);

		RealmConfigCodec realmCodec = new RealmConfigCodec();
		RealmConfigDocument doc = new RealmConfigDocument(
				RealmConfigDocument.CURRENT_FORMAT_VERSION,
				null,
				new RealmConfigDocument.RealmConfig(
						"acme",
						"Acme Corp",
						true,
						null,
						null,
						new RealmConfigDocument.BrandingConfig(
								"Acme", null, null, null, null, null, null, null, null, null,
								null, null, null, null, null, theme, overrides
						),
						null,
						List.of(),
						List.of(),
						List.of(),
						List.of(),
						null
				)
		);

		for (RealmExportFormat format : RealmExportFormat.values()) {
			String serialized = realmCodec.serialize(doc, format);
			RealmConfigDocument parsed = realmCodec.parse(serialized, format);
			assertThat(parsed.realm().branding().themeConfig()).isEqualTo(theme);
			assertThat(parsed.realm().branding().textOverrides()).isEqualTo(overrides);
		}
	}

	@Test
	void derivesLightAwareDefaultsAndHonorsExplicitStatusAndCaptchaTokens() {
		String legacyLightJson = """
				{
				  "colors": {
				    "primaryButton": "#635dff",
				    "primaryButtonLabel": "#ffffff",
				    "widgetBackground": "#ffffff",
				    "pageBackground": "#f7f8fa",
				    "headerText": "#1e212a",
				    "bodyText": "#1e212a"
				  }
				}
				""";
		BrandingThemeConfig parsedLegacy = BrandingJsonCodec.parseStrictThemeConfig(legacyLightJson);
		RealmBranding legacyBranding = new RealmBranding(
				UUID.randomUUID(), "Auth0 Test", null, null, null,
				null, null, null, null, null, null, null,
				null, null, null, null, parsedLegacy, BrandingTextOverrides.empty(), null
		);
		BrandingThemeConfig resolvedLight = BrandingThemeConfig.resolveEffective(legacyBranding);

		assertThat(resolvedLight.isLightWidgetSurface()).isTrue();
		assertThat(resolvedLight.effectiveCaptchaTheme()).isEqualTo("light");
		assertThat(resolvedLight.colors().widgetBorder()).isEqualTo("#e4e4e7");
		assertThat(resolvedLight.colors().inputLabelsAndPlaceholders()).isEqualTo("#52525b");
		assertThat(resolvedLight.colors().icons()).isEqualTo("#52525b");
		assertThat(resolvedLight.colors().error()).isEqualTo("#d03c38");
		assertThat(resolvedLight.colors().success()).isEqualTo("#13a688");

		String explicitJson = """
				{
				  "colors": {
				    "widgetBackground": "#ffffff",
				    "widgetBorder": "#c9cace",
				    "inputLabelsAndPlaceholders": "#65676e",
				    "icons": "#65676e",
				    "error": "#d03c38",
				    "success": "#13a688",
				    "pageBackground": "#f8fafc"
				  },
				  "widget": {
				    "captchaWidgetTheme": "DARK"
				  }
				}
				""";
		BrandingThemeConfig explicitParsed = BrandingJsonCodec.parseStrictThemeConfig(explicitJson);
		RealmBranding explicitBranding = new RealmBranding(
				UUID.randomUUID(), "Auth0 Custom", null, null, null,
				null, null, null, null, null, null, null,
				null, null, null, null, explicitParsed, BrandingTextOverrides.empty(), null
		);
		BrandingThemeConfig resolvedExplicit = BrandingThemeConfig.resolveEffective(explicitBranding);
		assertThat(resolvedExplicit.effectiveCaptchaTheme()).isEqualTo("dark");
		assertThat(resolvedExplicit.widget().captchaWidgetTheme()).isEqualTo(CaptchaWidgetTheme.DARK);
		assertThat(resolvedExplicit.colors().widgetBorder()).isEqualTo("#c9cace");
		assertThat(resolvedExplicit.colors().inputLabelsAndPlaceholders()).isEqualTo("#65676e");
		assertThat(resolvedExplicit.colors().icons()).isEqualTo("#65676e");

		String renderedCss = this.cssRenderer.render(resolvedExplicit);
		assertThat(renderedCss)
				.contains("--wb-color-scheme: light;")
				.contains("--wb-widget-border: #c9cace;")
				.contains("--wb-divider: #c9cace;")
				.contains("--wb-input-label: #65676e;")
				.contains("--wb-icon: #65676e;")
				.contains("--wb-error: #d03c38;")
				.contains("--wb-success: #13a688;");
	}

	private static double contrastRatio(String hex1, String hex2) {
		double l1 = RealmBranding.relativeLuminance(hex1);
		double l2 = RealmBranding.relativeLuminance(hex2);
		double lighter = Math.max(l1, l2);
		double darker = Math.min(l1, l2);
		return (lighter + 0.05) / (darker + 0.05);
	}

}
