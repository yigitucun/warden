package com.yigitucun.warden.admin.web;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.branding.application.BrandingTextResolver;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.application.RealmBrandingUpdate;
import com.yigitucun.warden.branding.domain.BrandingFontFamily;
import com.yigitucun.warden.branding.domain.BrandingJsonCodec;
import com.yigitucun.warden.branding.domain.BrandingTextOverrides;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig;
import com.yigitucun.warden.branding.domain.BrandingThemePresets;
import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
@RequestMapping("/admin/realms/{realm}/branding")
public class AdminBrandingController {

	private static final String HX_REQUEST_HEADER = "HX-Request";

	private final RealmService realmService;
	private final RealmBrandingService realmBrandingService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminBrandingController(
			RealmService realmService,
			RealmBrandingService realmBrandingService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.realmBrandingService = realmBrandingService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	@GetMapping
	public String settings(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		RealmBranding branding = this.realmBrandingService.getOrDefaults(realm.id());
		BrandingThemeConfig effectiveTheme = BrandingThemeConfig.resolveEffective(branding);
		AdminLayoutModel layout = this.layoutSupport.createLayout("branding", realm.name(), authentication, csrfToken);

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("branding", branding);
		model.addAttribute("effectiveTheme", effectiveTheme);
		model.addAttribute("effectiveThemeJson", BrandingJsonCodec.themeConfigToJson(effectiveTheme));
		model.addAttribute("fontsJson", BrandingJsonCodec.fontsToJson());
		if (!model.containsAttribute("brandingErrorMessage")) {
			model.addAttribute("brandingErrorMessage", null);
		}
		if (!model.containsAttribute("brandingStatusMessage")) {
			model.addAttribute("brandingStatusMessage", null);
		}
		return "pages/admin/branding/settings";
	}

	@GetMapping("/theme-studio")
	public String themeStudio(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		RealmBranding branding = this.realmBrandingService.getOrDefaults(realm.id());
		BrandingThemeConfig effectiveTheme = BrandingThemeConfig.resolveEffective(branding);
		populateThemeStudioModel(model, realm, branding, effectiveTheme, authentication, csrfToken, null);
		return "pages/admin/branding/themeStudio";
	}

	@PostMapping("/theme-studio")
	public String saveThemeStudio(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "themeConfigJson", required = false) String themeConfigJsonParam,
			@RequestParam(name = "displayName", required = false) String displayNameParam,
			@RequestParam(name = "footerText", required = false) String footerTextParam,
			@RequestParam(name = "supportUrl", required = false) String supportUrlParam,
			@RequestParam(name = "privacyUrl", required = false) String privacyUrlParam,
			@RequestParam(name = "termsUrl", required = false) String termsUrlParam,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) throws IOException {
		Realm realm = getRealmOrNotFound(realmName);
		RealmBranding existing = this.realmBrandingService.getOrDefaults(realm.id());
		boolean jsonResponse = wantsJson(request);

		try {
			String rawJson = resolveThemeConfigPayload(themeConfigJsonParam, request);
			BrandingThemeConfig validatedTheme = BrandingJsonCodec.parseStrictThemeConfig(rawJson);

			String nextDisplayName = displayNameParam != null ? displayNameParam : existing.displayName();
			String nextFooterText = footerTextParam != null ? footerTextParam : existing.footerText();
			String nextSupportUrl = supportUrlParam != null ? supportUrlParam : existing.supportUrl();
			String nextPrivacyUrl = privacyUrlParam != null ? privacyUrlParam : existing.privacyUrl();
			String nextTermsUrl = termsUrlParam != null ? termsUrlParam : existing.termsUrl();
			String nextLogoUrl = validatedTheme.widget() != null
					? validatedTheme.widget().logoUrl()
					: existing.logoUrl();
			String nextFaviconUrl = validatedTheme.page() != null
					? validatedTheme.page().faviconUrl()
					: existing.faviconUrl();

			RealmBrandingUpdate update = new RealmBrandingUpdate(
					nextDisplayName,
					nextLogoUrl,
					existing.logoDarkUrl(),
					nextFaviconUrl,
					existing.primaryColorLight(),
					existing.primaryColorDark(),
					existing.pageBgLight(),
					existing.pageBgDark(),
					existing.cardBgLight(),
					existing.cardBgDark(),
					existing.borderRadius(),
					nextSupportUrl,
					nextPrivacyUrl,
					nextTermsUrl,
					nextFooterText,
					validatedTheme,
					existing.textOverrides()
			);

			RealmBranding saved = this.realmBrandingService.save(realm.id(), update);
			BrandingThemeConfig effectiveSaved = BrandingThemeConfig.resolveEffective(saved);
			String details = "studio=theme, font=" + effectiveSaved.fonts().fontFamily().id()
					+ ", layout=" + effectiveSaved.page().pageLayout().cssValue();
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.REALM_BRANDING_UPDATED,
					"REALM_BRANDING",
					realm.id().toString(),
					request,
					details
			);

			String statusMessage = this.localizer.text("admin.branding.studio.toast.saved");
			if (jsonResponse) {
				Map<String, Object> payload = new LinkedHashMap<>();
				payload.put("status", "saved");
				payload.put("message", statusMessage);
				payload.put("themeConfig", effectiveSaved);
				payload.put("brand", buildBrandStateMap(saved));
				writeJsonResponse(response, HttpStatus.OK, payload);
				return null;
			}
			redirectAttributes.addFlashAttribute("brandingStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/branding/theme-studio";
		}
		catch (IllegalArgumentException ex) {
			String errorMessage = ex.getMessage() != null && !ex.getMessage().isBlank()
					? ex.getMessage()
					: this.localizer.text("admin.branding.error.invalid");
			if (jsonResponse) {
				Map<String, Object> payload = new LinkedHashMap<>();
				payload.put("error", errorMessage);
				writeJsonResponse(response, HttpStatus.BAD_REQUEST, payload);
				return null;
			}
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			BrandingThemeConfig effectiveTheme = BrandingThemeConfig.resolveEffective(existing);
			populateThemeStudioModel(model, realm, existing, effectiveTheme, authentication, csrfToken, errorMessage);
			return "pages/admin/branding/themeStudio";
		}
	}

	@GetMapping("/text-studio")
	public String textStudio(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		RealmBranding branding = this.realmBrandingService.getOrDefaults(realm.id());
		BrandingThemeConfig effectiveTheme = BrandingThemeConfig.resolveEffective(branding);
		populateTextStudioModel(model, realm, branding, effectiveTheme, authentication, csrfToken, null);
		return "pages/admin/branding/textStudio";
	}

	@PostMapping("/text-studio")
	public String saveTextStudio(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "textOverridesJson", required = false) String textOverridesJsonParam,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) throws IOException {
		Realm realm = getRealmOrNotFound(realmName);
		RealmBranding existing = this.realmBrandingService.getOrDefaults(realm.id());
		boolean jsonResponse = wantsJson(request);

		try {
			String rawJson = resolveBoundedJsonPayload(
					textOverridesJsonParam,
					request,
					BrandingTextOverrides.MAX_JSON_BYTES,
					"Text overrides payload"
			);
			BrandingTextOverrides validatedOverrides = BrandingJsonCodec.parseStrictTextOverrides(rawJson);

			RealmBrandingUpdate update = new RealmBrandingUpdate(
					existing.displayName(),
					existing.logoUrl(),
					existing.logoDarkUrl(),
					existing.faviconUrl(),
					existing.primaryColorLight(),
					existing.primaryColorDark(),
					existing.pageBgLight(),
					existing.pageBgDark(),
					existing.cardBgLight(),
					existing.cardBgDark(),
					existing.borderRadius(),
					existing.supportUrl(),
					existing.privacyUrl(),
					existing.termsUrl(),
					existing.footerText(),
					existing.themeConfig(),
					validatedOverrides
			);

			RealmBranding saved = this.realmBrandingService.save(realm.id(), update);
			BrandingTextOverrides savedOverrides = saved.textOverrides();
			String details = "studio=text, overrides=" + savedOverrides.totalOverrideCount()
					+ ", locales=" + savedOverrides.locales().size();
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.REALM_BRANDING_UPDATED,
					"REALM_BRANDING",
					realm.id().toString(),
					request,
					details
			);

			String statusMessage = this.localizer.text("admin.branding.textStudio.toast.saved");
			if (jsonResponse) {
				Map<String, Object> payload = new LinkedHashMap<>();
				payload.put("status", "saved");
				payload.put("message", statusMessage);
				payload.put("textOverrides", savedOverrides);
				payload.put("overrideCount", savedOverrides.totalOverrideCount());
				writeJsonResponse(response, HttpStatus.OK, payload);
				return null;
			}
			redirectAttributes.addFlashAttribute("brandingStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/branding/text-studio";
		}
		catch (IllegalArgumentException ex) {
			String errorMessage = ex.getMessage() != null && !ex.getMessage().isBlank()
					? ex.getMessage()
					: this.localizer.text("admin.branding.error.invalid");
			if (jsonResponse) {
				Map<String, Object> payload = new LinkedHashMap<>();
				payload.put("error", errorMessage);
				writeJsonResponse(response, HttpStatus.BAD_REQUEST, payload);
				return null;
			}
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			BrandingThemeConfig effectiveTheme = BrandingThemeConfig.resolveEffective(existing);
			populateTextStudioModel(model, realm, existing, effectiveTheme, authentication, csrfToken, errorMessage);
			return "pages/admin/branding/textStudio";
		}
	}

	@PostMapping
	public String save(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "displayName", required = false) String displayName,
			@RequestParam(name = "logoUrl", required = false) String logoUrl,
			@RequestParam(name = "logoDarkUrl", required = false) String logoDarkUrl,
			@RequestParam(name = "logoUrlDark", required = false) String logoUrlDark,
			@RequestParam(name = "faviconUrl", required = false) String faviconUrl,
			@RequestParam(name = "primaryColor", required = false) String primaryColor,
			@RequestParam(name = "pageBackground", required = false) String pageBackground,
			@RequestParam(name = "primaryColorLight", required = false) String primaryColorLight,
			@RequestParam(name = "primaryColorDark", required = false) String primaryColorDark,
			@RequestParam(name = "pageBgLight", required = false) String pageBgLight,
			@RequestParam(name = "pageBgDark", required = false) String pageBgDark,
			@RequestParam(name = "cardBgLight", required = false) String cardBgLight,
			@RequestParam(name = "cardBgDark", required = false) String cardBgDark,
			@RequestParam(name = "borderRadius", required = false) String borderRadius,
			@RequestParam(name = "supportUrl", required = false) String supportUrl,
			@RequestParam(name = "privacyUrl", required = false) String privacyUrl,
			@RequestParam(name = "termsUrl", required = false) String termsUrl,
			@RequestParam(name = "footerText", required = false) String footerText,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		RealmBranding existing = this.realmBrandingService.getOrDefaults(realm.id());
		BrandingThemeConfig effectiveBefore = BrandingThemeConfig.resolveEffective(existing);

		String nextDisplayName = displayName != null ? displayName : existing.displayName();
		String nextLogoUrl = logoUrl != null ? logoUrl : existing.logoUrl();
		String submittedDarkLogo = logoDarkUrl != null ? logoDarkUrl : logoUrlDark;
		String nextLogoDarkUrl = submittedDarkLogo != null ? submittedDarkLogo : existing.logoDarkUrl();
		String nextFaviconUrl = faviconUrl != null ? faviconUrl : existing.faviconUrl();
		String nextSupportUrl = supportUrl != null ? supportUrl : existing.supportUrl();
		String nextPrivacyUrl = privacyUrl != null ? privacyUrl : existing.privacyUrl();
		String nextTermsUrl = termsUrl != null ? termsUrl : existing.termsUrl();
		String nextFooterText = footerText != null ? footerText : existing.footerText();

		boolean primaryAlreadyCustom = existing.primaryColorLight() != null
				|| existing.primaryColorDark() != null
				|| (existing.themeConfig().colors() != null && existing.themeConfig().colors().primaryButton() != null);
		String trimmedQuickPrimary = primaryColor != null ? emptyToNull(primaryColor) : null;
		boolean quickPrimaryChanged = primaryColor != null && (
				trimmedQuickPrimary == null
						? primaryAlreadyCustom
						: (primaryAlreadyCustom || !trimmedQuickPrimary.equalsIgnoreCase(effectiveBefore.colors().primaryButton()))
		);

		boolean pageBgAlreadyCustom = existing.pageBgLight() != null
				|| existing.pageBgDark() != null
				|| existing.themeConfig().effectivePageBackground() != null;
		String trimmedQuickPageBg = pageBackground != null ? emptyToNull(pageBackground) : null;
		boolean quickPageBgChanged = pageBackground != null && (
				trimmedQuickPageBg == null
						? pageBgAlreadyCustom
						: (pageBgAlreadyCustom || !trimmedQuickPageBg.equalsIgnoreCase(effectiveBefore.colors().pageBackground()))
		);

		String nextPrimaryLight = quickPrimaryChanged
				? trimmedQuickPrimary
				: (primaryColorLight != null ? primaryColorLight : existing.primaryColorLight());
		String nextPrimaryDark = quickPrimaryChanged
				? trimmedQuickPrimary
				: (primaryColorDark != null ? primaryColorDark : existing.primaryColorDark());
		String nextPageBgLight = quickPageBgChanged
				? trimmedQuickPageBg
				: (pageBgLight != null ? pageBgLight : existing.pageBgLight());
		String nextPageBgDark = quickPageBgChanged
				? trimmedQuickPageBg
				: (pageBgDark != null ? pageBgDark : existing.pageBgDark());
		String nextCardBgLight = cardBgLight != null ? cardBgLight : existing.cardBgLight();
		String nextCardBgDark = cardBgDark != null ? cardBgDark : existing.cardBgDark();
		String nextBorderRadius = borderRadius != null ? borderRadius : existing.borderRadius();

		BrandingThemeConfig syncedTheme = syncHubChangesIntoThemeConfig(
				existing.themeConfig(),
				logoUrl,
				faviconUrl,
				quickPrimaryChanged,
				trimmedQuickPrimary,
				quickPageBgChanged,
				trimmedQuickPageBg
		);

		RealmBrandingUpdate update = new RealmBrandingUpdate(
				nextDisplayName,
				nextLogoUrl,
				nextLogoDarkUrl,
				nextFaviconUrl,
				nextPrimaryLight,
				nextPrimaryDark,
				nextPageBgLight,
				nextPageBgDark,
				nextCardBgLight,
				nextCardBgDark,
				nextBorderRadius,
				nextSupportUrl,
				nextPrivacyUrl,
				nextTermsUrl,
				nextFooterText,
				syncedTheme,
				existing.textOverrides()
		);
		try {
			RealmBranding saved = this.realmBrandingService.save(realm.id(), update);
			BrandingThemeConfig effectiveSaved = BrandingThemeConfig.resolveEffective(saved);
			String details = "customized=" + saved.isCustomized()
					+ ", radius=" + (saved.borderRadius() != null ? saved.borderRadius() : "default");
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.REALM_BRANDING_UPDATED,
					"REALM_BRANDING",
					realm.id().toString(),
					request,
					details
			);
			String statusMessage = this.localizer.text("admin.branding.status.saved");
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("branding", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("branding", saved);
				model.addAttribute("effectiveTheme", effectiveSaved);
				model.addAttribute("effectiveThemeJson", BrandingJsonCodec.themeConfigToJson(effectiveSaved));
				model.addAttribute("fontsJson", BrandingJsonCodec.fontsToJson());
				model.addAttribute("oobUpdateStudioBadges", true);
				model.addAttribute("brandingErrorMessage", null);
				model.addAttribute("brandingStatusMessage", statusMessage);
				return "pages/admin/branding/brandingForm";
			}
			redirectAttributes.addFlashAttribute("brandingStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/branding";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			RealmBranding submitted = new RealmBranding(
					realm.id(),
					emptyToNull(nextDisplayName),
					emptyToNull(nextLogoUrl),
					emptyToNull(nextLogoDarkUrl),
					emptyToNull(nextFaviconUrl),
					emptyToNull(nextPrimaryLight),
					emptyToNull(nextPrimaryDark),
					emptyToNull(nextPageBgLight),
					emptyToNull(nextPageBgDark),
					emptyToNull(nextCardBgLight),
					emptyToNull(nextCardBgDark),
					emptyToNull(nextBorderRadius),
					emptyToNull(nextSupportUrl),
					emptyToNull(nextPrivacyUrl),
					emptyToNull(nextTermsUrl),
					emptyToNull(nextFooterText),
					existing.themeConfig(),
					existing.textOverrides(),
					existing.updatedAt()
			);
			String errorMessage = ex.getMessage() != null && !ex.getMessage().isBlank()
					? ex.getMessage()
					: this.localizer.text("admin.branding.error.invalid");
			AdminLayoutModel layout = this.layoutSupport.createLayout("branding", realm.name(), authentication, csrfToken);
			model.addAttribute("layout", layout);
			model.addAttribute("realm", realm);
			model.addAttribute("branding", submitted);
			model.addAttribute("effectiveTheme", effectiveBefore);
			model.addAttribute("effectiveThemeJson", BrandingJsonCodec.themeConfigToJson(effectiveBefore));
			model.addAttribute("fontsJson", BrandingJsonCodec.fontsToJson());
			model.addAttribute("submittedPrimaryColor", primaryColor);
			model.addAttribute("submittedPageBackground", pageBackground);
			model.addAttribute("brandingErrorMessage", errorMessage);
			model.addAttribute("brandingStatusMessage", null);
			if (isHtmxRequest(hxRequest)) {
				return "pages/admin/branding/brandingForm";
			}
			return "pages/admin/branding/settings";
		}
	}

	@PostMapping("/reset")
	public String reset(
			@PathVariable("realm") String realmName,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		this.realmBrandingService.reset(realm.id());
		this.auditLogService.recordForActor(
				realm.id(),
				authentication,
				AuditAction.REALM_BRANDING_RESET,
				"REALM_BRANDING",
				realm.id().toString(),
				request,
				"reset=true"
		);
		String statusMessage = this.localizer.text("admin.branding.status.reset");
		if (isHtmxRequest(hxRequest)) {
			AdminLayoutModel layout = this.layoutSupport.createLayout("branding", realm.name(), authentication, csrfToken);
			RealmBranding defaults = RealmBranding.defaults(realm.id());
			BrandingThemeConfig effectiveDefaults = BrandingThemeConfig.resolveEffective(defaults);
			model.addAttribute("layout", layout);
			model.addAttribute("realm", realm);
			model.addAttribute("branding", defaults);
			model.addAttribute("effectiveTheme", effectiveDefaults);
			model.addAttribute("effectiveThemeJson", BrandingJsonCodec.themeConfigToJson(effectiveDefaults));
			model.addAttribute("fontsJson", BrandingJsonCodec.fontsToJson());
			model.addAttribute("oobUpdateStudioBadges", true);
			model.addAttribute("brandingErrorMessage", null);
			model.addAttribute("brandingStatusMessage", statusMessage);
			return "pages/admin/branding/brandingForm";
		}
		redirectAttributes.addFlashAttribute("brandingStatusMessage", statusMessage);
		return "redirect:/admin/realms/" + realm.name() + "/branding";
	}

	private void populateThemeStudioModel(
			Model model,
			Realm realm,
			RealmBranding branding,
			BrandingThemeConfig effectiveTheme,
			Authentication authentication,
			CsrfToken csrfToken,
			String studioErrorMessage
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("branding", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("branding", branding);
		model.addAttribute("effectiveTheme", effectiveTheme);
		model.addAttribute("initialThemeJson", BrandingJsonCodec.themeConfigToJson(effectiveTheme));
		model.addAttribute("initialBrandJson", BrandingJsonCodec.toJson(buildBrandStateMap(branding)));
		model.addAttribute("presetsJson", BrandingJsonCodec.presetsToJson());
		model.addAttribute("fontsJson", BrandingJsonCodec.fontsToJson());
		model.addAttribute("presets", BrandingThemePresets.all());
		model.addAttribute("fonts", BrandingFontFamily.values());
		model.addAttribute("studioErrorMessage", studioErrorMessage);
	}

	private void populateTextStudioModel(
			Model model,
			Realm realm,
			RealmBranding branding,
			BrandingThemeConfig effectiveTheme,
			Authentication authentication,
			CsrfToken csrfToken,
			String studioErrorMessage
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("branding", realm.name(), authentication, csrfToken);
		String brandDisplayName = resolveBrandDisplayName(realm, branding);
		String initialLocale = BrandingTextOverrides.SUPPORTED_LOCALES.contains(this.localizer.languageCode())
				? this.localizer.languageCode()
				: BrandingTextOverrides.DEFAULT_LOCALE;

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("branding", branding);
		model.addAttribute("effectiveTheme", effectiveTheme);
		model.addAttribute("effectiveThemeJson", BrandingJsonCodec.themeConfigToJson(effectiveTheme));
		model.addAttribute("fontsJson", BrandingJsonCodec.fontsToJson());
		model.addAttribute("brandDisplayName", brandDisplayName);
		model.addAttribute("initialLocale", initialLocale);
		model.addAttribute("supportedLocales", BrandingTextOverrides.SUPPORTED_LOCALES);
		model.addAttribute("studioScreenFields", BrandingTextOverrides.STUDIO_SCREEN_FIELDS);
		model.addAttribute("allowedVariables", BrandingTextResolver.ALLOWED_TEMPLATE_VARIABLES);
		model.addAttribute("initialOverridesJson", BrandingJsonCodec.textOverridesToJson(branding.textOverrides()));
		model.addAttribute("defaultMessagesJson", BrandingJsonCodec.toJson(buildDefaultMessagesMap(brandDisplayName)));
		model.addAttribute("schemaJson", BrandingJsonCodec.toJson(buildTextStudioSchemaMap()));
		model.addAttribute("studioErrorMessage", studioErrorMessage);
	}

	private String resolveBrandDisplayName(Realm realm, RealmBranding branding) {
		return this.localizer.effectiveBrandName(branding, realm.displayName());
	}

	private static Map<String, Object> buildBrandStateMap(RealmBranding branding) {
		Map<String, Object> map = new LinkedHashMap<>(5);
		map.put("displayName", branding != null && branding.displayName() != null ? branding.displayName() : "");
		map.put("footerText", branding != null && branding.footerText() != null ? branding.footerText() : "");
		map.put("supportUrl", branding != null && branding.supportUrl() != null ? branding.supportUrl() : "");
		map.put("privacyUrl", branding != null && branding.privacyUrl() != null ? branding.privacyUrl() : "");
		map.put("termsUrl", branding != null && branding.termsUrl() != null ? branding.termsUrl() : "");
		return map;
	}

	private Map<String, Object> buildTextStudioSchemaMap() {
		Map<String, Object> schema = new LinkedHashMap<>();

		List<Map<String, String>> locales = new ArrayList<>(BrandingTextOverrides.SUPPORTED_LOCALES.size());
		for (String code : BrandingTextOverrides.SUPPORTED_LOCALES) {
			Map<String, String> item = new LinkedHashMap<>();
			item.put("code", code);
			item.put("name", this.localizer.text("admin.branding.textStudio.locale." + code));
			locales.add(item);
		}
		schema.put("locales", locales);

		List<Map<String, Object>> screens = new ArrayList<>(BrandingTextOverrides.STUDIO_SCREENS.size());
		for (String screenId : BrandingTextOverrides.STUDIO_SCREENS) {
			Map<String, Object> item = new LinkedHashMap<>();
			item.put("id", screenId);
			item.put("label", this.localizer.text(screenLabelMessageKey(screenId)));
			item.put("fields", BrandingTextOverrides.fieldsForStudioScreen(screenId));
			screens.add(item);
		}
		schema.put("screens", screens);
		schema.put("variables", BrandingTextResolver.ALLOWED_TEMPLATE_VARIABLES);
		schema.put("maxValueLength", BrandingTextOverrides.MAX_VALUE_LENGTH);
		return schema;
	}

	private Map<String, Object> buildDefaultMessagesMap(String brandDisplayName) {
		Map<String, Object> byLocale = new LinkedHashMap<>();
		for (String localeCode : BrandingTextOverrides.SUPPORTED_LOCALES) {
			Locale loc = Locale.forLanguageTag(localeCode);
			Map<String, Map<String, String>> screens = new LinkedHashMap<>();

			Map<String, String> login = new LinkedHashMap<>();
			login.put("pageTitle", this.localizer.textForLocale(loc, "login.pageTitle", brandDisplayName));
			login.put("title", brandDisplayName);
			login.put("description", this.localizer.textForLocale(loc, "login.subtitle"));
			login.put("buttonText", this.localizer.textForLocale(loc, "login.action.signIn"));
			login.put("usernameLabel", this.localizer.textForLocale(loc, "login.field.username"));
			login.put("usernamePlaceholder", this.localizer.textForLocale(loc, "login.field.usernamePlaceholder"));
			login.put("passwordLabel", this.localizer.textForLocale(loc, "login.field.password"));
			login.put("passwordPlaceholder", this.localizer.textForLocale(loc, "login.field.passwordPlaceholder"));
			login.put("forgotPasswordText", this.localizer.textForLocale(loc, "login.action.forgotPassword"));
			login.put("separatorText", this.localizer.textForLocale(loc, "login.divider.orContinueWith"));
			login.put("federatedConnectionButtonText", this.localizer.textForLocale(loc, "login.action.continueWith", "${connectionName}"));
			login.put("organizationButtonText", this.localizer.textForLocale(loc, "login.org.action.signInWithOrg"));
			login.put("footerText", this.localizer.textForLocale(loc, "login.prompt.noAccount"));
			login.put("footerLinkText", this.localizer.textForLocale(loc, "login.action.createAccount"));
			login.put("passkeyButtonText", this.localizer.textForLocale(loc, "login.action.signInWithPasskey"));
			login.put("passwordlessButtonText", this.localizer.textForLocale(loc, "login.action.signInWithEmail"));
			login.put("identifierLabel", this.localizer.textForLocale(loc, "login.hrd.field.identifier"));
			login.put("identifierPlaceholder", this.localizer.textForLocale(loc, "login.hrd.field.identifierPlaceholder"));
			screens.put("login", login);

			Map<String, String> signup = new LinkedHashMap<>();
			signup.put("pageTitle", this.localizer.textForLocale(loc, "register.pageTitle", brandDisplayName));
			signup.put("title", brandDisplayName);
			signup.put("description", this.localizer.textForLocale(loc, "register.subtitle"));
			signup.put("buttonText", this.localizer.textForLocale(loc, "register.action.submit"));
			signup.put("usernameLabel", this.localizer.textForLocale(loc, "admin.users.field.username"));
			signup.put("usernamePlaceholder", this.localizer.textForLocale(loc, "admin.users.field.usernamePlaceholder"));
			signup.put("emailLabel", this.localizer.textForLocale(loc, "admin.users.field.email"));
			signup.put("emailPlaceholder", this.localizer.textForLocale(loc, "admin.users.field.emailPlaceholder"));
			signup.put("passwordLabel", this.localizer.textForLocale(loc, "login.field.password"));
			signup.put("passwordPlaceholder", this.localizer.textForLocale(loc, "admin.users.field.passwordPlaceholder"));
			signup.put("separatorText", this.localizer.textForLocale(loc, "login.divider.orContinueWith"));
			signup.put("federatedConnectionButtonText", this.localizer.textForLocale(loc, "login.action.continueWith", "${connectionName}"));
			signup.put("footerText", this.localizer.textForLocale(loc, "register.prompt.haveAccount"));
			signup.put("footerLinkText", this.localizer.textForLocale(loc, "register.action.signIn"));
			screens.put("signup", signup);

			Map<String, String> mfa = new LinkedHashMap<>();
			mfa.put("pageTitle", this.localizer.textForLocale(loc, "login.mfa.pageTitle", brandDisplayName));
			mfa.put("title", brandDisplayName);
			mfa.put("description", this.localizer.textForLocale(loc, "login.mfa.subtitle", "alice@acme.test"));
			mfa.put("codeLabel", this.localizer.textForLocale(loc, "login.mfa.field.otpCode"));
			mfa.put("codePlaceholder", this.localizer.textForLocale(loc, "login.mfa.field.codePlaceholder"));
			mfa.put("buttonText", this.localizer.textForLocale(loc, "login.mfa.action.verify"));
			mfa.put("backToLoginText", this.localizer.textForLocale(loc, "login.mfa.action.backToLogin"));
			screens.put("mfa", mfa);

			Map<String, String> passkey = new LinkedHashMap<>();
			passkey.put("pageTitle", this.localizer.textForLocale(loc, "admin.branding.studio.preview.passkey.title"));
			passkey.put("title", this.localizer.textForLocale(loc, "admin.branding.studio.preview.passkey.title"));
			passkey.put("description", this.localizer.textForLocale(loc, "admin.branding.studio.preview.passkey.subtitle"));
			passkey.put("buttonText", this.localizer.textForLocale(loc, "login.action.signInWithPasskey"));
			passkey.put("secondaryButtonText", this.localizer.textForLocale(loc, "admin.branding.studio.preview.passkey.fallbackButton"));
			screens.put("passkey", passkey);

			Map<String, String> passwordless = new LinkedHashMap<>();
			passwordless.put("pageTitle", this.localizer.textForLocale(loc, "passwordless.pageTitle", brandDisplayName));
			passwordless.put("title", brandDisplayName);
			passwordless.put("description", this.localizer.textForLocale(loc, "passwordless.otp.subtitle"));
			passwordless.put("emailLabel", this.localizer.textForLocale(loc, "admin.users.field.email"));
			passwordless.put("emailPlaceholder", this.localizer.textForLocale(loc, "admin.users.field.emailPlaceholder"));
			passwordless.put("codeLabel", this.localizer.textForLocale(loc, "passwordless.otp.field.code"));
			passwordless.put("buttonText", this.localizer.textForLocale(loc, "passwordless.otp.action.send"));
			passwordless.put("backToLoginText", this.localizer.textForLocale(loc, "login.mfa.action.backToLogin"));
			screens.put("passwordless", passwordless);

			Map<String, String> forgotPassword = new LinkedHashMap<>();
			forgotPassword.put("pageTitle", this.localizer.textForLocale(loc, "forgotPassword.pageTitle", brandDisplayName));
			forgotPassword.put("title", brandDisplayName);
			forgotPassword.put("description", this.localizer.textForLocale(loc, "forgotPassword.subtitle"));
			forgotPassword.put("emailLabel", this.localizer.textForLocale(loc, "admin.users.field.email"));
			forgotPassword.put("emailPlaceholder", this.localizer.textForLocale(loc, "admin.users.field.emailPlaceholder"));
			forgotPassword.put("buttonText", this.localizer.textForLocale(loc, "forgotPassword.action.submit"));
			forgotPassword.put("backToLoginText", this.localizer.textForLocale(loc, "forgotPassword.action.backToLogin"));
			screens.put("forgot-password", forgotPassword);

			Map<String, String> consent = new LinkedHashMap<>();
			consent.put("pageTitle", this.localizer.textForLocale(loc, "consent.pageTitle", brandDisplayName));
			consent.put("title", this.localizer.textForLocale(loc, "consent.title"));
			consent.put("description", this.localizer.textForLocale(loc, "consent.subtitle", "${clientName}"));
			consent.put("buttonText", this.localizer.textForLocale(loc, "consent.action.approve"));
			consent.put("secondaryButtonText", this.localizer.textForLocale(loc, "consent.action.deny"));
			screens.put("consent", consent);

			Map<String, String> deviceCode = new LinkedHashMap<>();
			deviceCode.put("pageTitle", this.localizer.textForLocale(loc, "device.verification.pageTitle", brandDisplayName));
			deviceCode.put("title", this.localizer.textForLocale(loc, "device.verification.title"));
			deviceCode.put("description", this.localizer.textForLocale(loc, "device.verification.subtitle"));
			deviceCode.put("codeLabel", this.localizer.textForLocale(loc, "device.verification.codeLabel"));
			deviceCode.put("codePlaceholder", this.localizer.textForLocale(loc, "device.verification.codePlaceholder"));
			deviceCode.put("buttonText", this.localizer.textForLocale(loc, "device.verification.submit"));
			deviceCode.put("secondaryButtonText", this.localizer.textForLocale(loc, "device.verification.confirm.deny"));
			screens.put("device-code", deviceCode);

			byLocale.put(localeCode, screens);
		}
		return byLocale;
	}

	private static String screenLabelMessageKey(String screenId) {
		return switch (screenId) {
			case "signup" -> "admin.branding.studio.screen.signup";
			case "mfa" -> "admin.branding.studio.screen.mfa";
			case "passkey" -> "admin.branding.studio.screen.passkey";
			case "passwordless" -> "admin.branding.studio.screen.passwordless";
			case "forgot-password" -> "admin.branding.studio.screen.forgotPassword";
			case "consent" -> "admin.branding.studio.screen.consent";
			case "device-code" -> "admin.branding.studio.screen.deviceCode";
			default -> "admin.branding.studio.screen.login";
		};
	}

	private static BrandingThemeConfig syncHubChangesIntoThemeConfig(
			BrandingThemeConfig existingTheme,
			String submittedLogoUrl,
			String submittedFaviconUrl,
			boolean updatePrimaryColor,
			String nextPrimaryColor,
			boolean updatePageBackground,
			String nextPageBackground
	) {
		BrandingThemeConfig base = existingTheme != null ? existingTheme : BrandingThemeConfig.empty();
		BrandingThemeConfig.Colors currentColors = base.colors();
		BrandingThemeConfig.Widget currentWidget = base.widget();
		BrandingThemeConfig.Page currentPage = base.page();

		boolean touchColors = updatePrimaryColor || updatePageBackground;
		BrandingThemeConfig.Colors nextColors = currentColors;
		if (touchColors) {
			String primaryButton = updatePrimaryColor
					? nextPrimaryColor
					: (currentColors != null ? currentColors.primaryButton() : null);
			String primaryButtonLabel = updatePrimaryColor
					? (nextPrimaryColor != null && RealmBranding.HEX_COLOR_PATTERN.matcher(nextPrimaryColor).matches()
							? RealmBranding.computePrimaryForeground(nextPrimaryColor)
							: null)
					: (currentColors != null ? currentColors.primaryButtonLabel() : null);
			String pageBg = updatePageBackground
					? nextPageBackground
					: (currentColors != null ? currentColors.pageBackground() : null);
			BrandingThemeConfig.Colors candidateColors = new BrandingThemeConfig.Colors(
					primaryButton,
					primaryButtonLabel,
					currentColors != null ? currentColors.secondaryButtonBorder() : null,
					currentColors != null ? currentColors.secondaryButtonLabel() : null,
					currentColors != null ? currentColors.baseFocusColor() : null,
					currentColors != null ? currentColors.baseHoverColor() : null,
					currentColors != null ? currentColors.linksColor() : null,
					currentColors != null ? currentColors.headerText() : null,
					currentColors != null ? currentColors.bodyText() : null,
					currentColors != null ? currentColors.widgetBackground() : null,
					currentColors != null ? currentColors.inputBackground() : null,
					currentColors != null ? currentColors.inputBorder() : null,
					currentColors != null ? currentColors.inputText() : null,
					currentColors != null ? currentColors.readOnlyBackground() : null,
					pageBg,
					currentColors != null ? currentColors.widgetBorder() : null,
					currentColors != null ? currentColors.inputLabelsAndPlaceholders() : null,
					currentColors != null ? currentColors.icons() : null,
					currentColors != null ? currentColors.error() : null,
					currentColors != null ? currentColors.success() : null
			);
			nextColors = candidateColors.isEmpty() ? null : candidateColors;
		}

		BrandingThemeConfig.Widget nextWidget = currentWidget;
		if (submittedLogoUrl != null) {
			String normalizedLogo = emptyToNull(submittedLogoUrl);
			boolean hadWidgetLogo = currentWidget != null && currentWidget.logoUrl() != null;
			if (normalizedLogo != null || hadWidgetLogo) {
				BrandingThemeConfig.Widget candidateWidget = new BrandingThemeConfig.Widget(
						currentWidget != null ? currentWidget.logoPosition() : null,
						normalizedLogo,
						currentWidget != null ? currentWidget.logoHeightPx() : null,
						currentWidget != null ? currentWidget.headerTextAlignment() : null,
						currentWidget != null ? currentWidget.socialButtonsLayout() : null,
						currentWidget != null ? currentWidget.captchaWidgetTheme() : null
				);
				nextWidget = candidateWidget.isEmpty() ? null : candidateWidget;
			}
		}

		BrandingThemeConfig.Page nextPage = currentPage;
		boolean updateFavicon = submittedFaviconUrl != null && (
				emptyToNull(submittedFaviconUrl) != null
						|| (currentPage != null && currentPage.faviconUrl() != null)
		);
		if (updateFavicon || updatePageBackground) {
			BrandingThemeConfig.Page candidatePage = new BrandingThemeConfig.Page(
					updateFavicon
							? emptyToNull(submittedFaviconUrl)
							: (currentPage != null ? currentPage.faviconUrl() : null),
					currentPage != null ? currentPage.pageLayout() : null,
					updatePageBackground
							? nextPageBackground
							: (currentPage != null ? currentPage.backgroundColor() : null),
					currentPage != null ? currentPage.backgroundImageUrl() : null
			);
			nextPage = candidatePage.isEmpty() ? null : candidatePage;
		}

		BrandingThemeConfig merged = new BrandingThemeConfig(
				nextColors,
				base.fonts(),
				base.borders(),
				nextWidget,
				nextPage
		);
		return merged.isEmpty() ? BrandingThemeConfig.empty() : merged;
	}

	private static String resolveThemeConfigPayload(String paramValue, HttpServletRequest request) throws IOException {
		return resolveBoundedJsonPayload(
				paramValue,
				request,
				BrandingJsonCodec.MAX_THEME_JSON_BYTES,
				"Theme configuration"
		);
	}

	private static String resolveBoundedJsonPayload(
			String paramValue,
			HttpServletRequest request,
			int maxBytes,
			String label
	) throws IOException {
		if (paramValue != null && !paramValue.isBlank()) {
			return paramValue;
		}
		String contentType = request.getContentType();
		if (contentType != null && contentType.toLowerCase(Locale.ROOT).startsWith(MediaType.APPLICATION_JSON_VALUE)) {
			byte[] bytes = readBoundedBody(request.getInputStream(), maxBytes + 1);
			if (bytes.length > maxBytes) {
				throw new IllegalArgumentException(label + " exceeds maximum size of " + maxBytes + " bytes");
			}
			return new String(bytes, StandardCharsets.UTF_8);
		}
		return paramValue;
	}

	private static byte[] readBoundedBody(InputStream in, int maxBytes) throws IOException {
		return in.readNBytes(maxBytes);
	}

	private static boolean wantsJson(HttpServletRequest request) {
		String accept = request.getHeader(HttpHeaders.ACCEPT);
		if (accept != null) {
			String lower = accept.toLowerCase(Locale.ROOT);
			if (lower.contains(MediaType.APPLICATION_JSON_VALUE) && !lower.contains(MediaType.TEXT_HTML_VALUE)) {
				return true;
			}
		}
		String contentType = request.getContentType();
		return contentType != null && contentType.toLowerCase(Locale.ROOT).startsWith(MediaType.APPLICATION_JSON_VALUE);
	}

	private static void writeJsonResponse(
			HttpServletResponse response,
			HttpStatus status,
			Map<String, Object> payload
	) throws IOException {
		response.setStatus(status.value());
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		response.setContentType(MediaType.APPLICATION_JSON_VALUE);
		response.getWriter().write(BrandingJsonCodec.toJson(payload));
		response.getWriter().flush();
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

	private static String emptyToNull(String value) {
		if (value == null) {
			return null;
		}
		String trimmed = value.trim();
		return trimmed.isEmpty() ? null : trimmed;
	}

}
