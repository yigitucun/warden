package com.yigitucun.warden.admin.web;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.application.RealmBrandingUpdate;
import com.yigitucun.warden.branding.domain.BrandingFontFamily;
import com.yigitucun.warden.branding.domain.BrandingJsonCodec;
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
		AdminLayoutModel layout = this.layoutSupport.createLayout("branding", realm.name(), authentication, csrfToken);

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("branding", branding);
		model.addAttribute("effectiveTheme", BrandingThemeConfig.resolveEffective(branding));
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

			String nextLogoUrl = validatedTheme.widget() != null
					? validatedTheme.widget().logoUrl()
					: existing.logoUrl();
			String nextFaviconUrl = validatedTheme.page() != null
					? validatedTheme.page().faviconUrl()
					: existing.faviconUrl();

			RealmBrandingUpdate update = new RealmBrandingUpdate(
					existing.displayName(),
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
					existing.supportUrl(),
					existing.privacyUrl(),
					existing.termsUrl(),
					existing.footerText(),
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

	@PostMapping
	public String save(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "displayName", defaultValue = "") String displayName,
			@RequestParam(name = "logoUrl", defaultValue = "") String logoUrl,
			@RequestParam(name = "logoDarkUrl", defaultValue = "") String logoDarkUrl,
			@RequestParam(name = "faviconUrl", defaultValue = "") String faviconUrl,
			@RequestParam(name = "primaryColorLight", required = false) String primaryColorLight,
			@RequestParam(name = "primaryColorDark", required = false) String primaryColorDark,
			@RequestParam(name = "pageBgLight", required = false) String pageBgLight,
			@RequestParam(name = "pageBgDark", required = false) String pageBgDark,
			@RequestParam(name = "cardBgLight", required = false) String cardBgLight,
			@RequestParam(name = "cardBgDark", required = false) String cardBgDark,
			@RequestParam(name = "borderRadius", required = false) String borderRadius,
			@RequestParam(name = "supportUrl", defaultValue = "") String supportUrl,
			@RequestParam(name = "privacyUrl", defaultValue = "") String privacyUrl,
			@RequestParam(name = "termsUrl", defaultValue = "") String termsUrl,
			@RequestParam(name = "footerText", defaultValue = "") String footerText,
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
		BrandingThemeConfig syncedTheme = syncHubAssetsIntoThemeConfig(existing.themeConfig(), logoUrl, faviconUrl);
		RealmBrandingUpdate update = new RealmBrandingUpdate(
				displayName,
				logoUrl,
				logoDarkUrl,
				faviconUrl,
				primaryColorLight != null ? primaryColorLight : existing.primaryColorLight(),
				primaryColorDark != null ? primaryColorDark : existing.primaryColorDark(),
				pageBgLight != null ? pageBgLight : existing.pageBgLight(),
				pageBgDark != null ? pageBgDark : existing.pageBgDark(),
				cardBgLight != null ? cardBgLight : existing.cardBgLight(),
				cardBgDark != null ? cardBgDark : existing.cardBgDark(),
				borderRadius != null ? borderRadius : existing.borderRadius(),
				supportUrl,
				privacyUrl,
				termsUrl,
				footerText,
				syncedTheme,
				existing.textOverrides()
		);
		try {
			RealmBranding saved = this.realmBrandingService.save(realm.id(), update);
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
					emptyToNull(displayName),
					emptyToNull(logoUrl),
					emptyToNull(logoDarkUrl),
					emptyToNull(faviconUrl),
					primaryColorLight != null ? emptyToNull(primaryColorLight) : existing.primaryColorLight(),
					primaryColorDark != null ? emptyToNull(primaryColorDark) : existing.primaryColorDark(),
					pageBgLight != null ? emptyToNull(pageBgLight) : existing.pageBgLight(),
					pageBgDark != null ? emptyToNull(pageBgDark) : existing.pageBgDark(),
					cardBgLight != null ? emptyToNull(cardBgLight) : existing.cardBgLight(),
					cardBgDark != null ? emptyToNull(cardBgDark) : existing.cardBgDark(),
					borderRadius != null ? emptyToNull(borderRadius) : existing.borderRadius(),
					emptyToNull(supportUrl),
					emptyToNull(privacyUrl),
					emptyToNull(termsUrl),
					emptyToNull(footerText),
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
			model.addAttribute("effectiveTheme", BrandingThemeConfig.resolveEffective(existing));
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
			model.addAttribute("layout", layout);
			model.addAttribute("realm", realm);
			model.addAttribute("branding", RealmBranding.defaults(realm.id()));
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
		model.addAttribute("presetsJson", BrandingJsonCodec.presetsToJson());
		model.addAttribute("fontsJson", BrandingJsonCodec.fontsToJson());
		model.addAttribute("presets", BrandingThemePresets.all());
		model.addAttribute("fonts", BrandingFontFamily.values());
		model.addAttribute("studioErrorMessage", studioErrorMessage);
	}

	private static BrandingThemeConfig syncHubAssetsIntoThemeConfig(
			BrandingThemeConfig existingTheme,
			String submittedLogoUrl,
			String submittedFaviconUrl
	) {
		if (existingTheme == null || existingTheme.isEmpty()) {
			return existingTheme;
		}
		BrandingThemeConfig.Widget nextWidget = existingTheme.widget();
		if (nextWidget != null && nextWidget.logoUrl() != null) {
			nextWidget = new BrandingThemeConfig.Widget(
					nextWidget.logoPosition(),
					emptyToNull(submittedLogoUrl),
					nextWidget.logoHeightPx(),
					nextWidget.headerTextAlignment(),
					nextWidget.socialButtonsLayout()
			);
		}
		BrandingThemeConfig.Page nextPage = existingTheme.page();
		if (nextPage != null && nextPage.faviconUrl() != null) {
			nextPage = new BrandingThemeConfig.Page(
					emptyToNull(submittedFaviconUrl),
					nextPage.pageLayout(),
					nextPage.backgroundColor(),
					nextPage.backgroundImageUrl()
			);
		}
		return new BrandingThemeConfig(
				existingTheme.colors(),
				existingTheme.fonts(),
				existingTheme.borders(),
				nextWidget,
				nextPage
		);
	}

	private static String resolveThemeConfigPayload(String paramValue, HttpServletRequest request) throws IOException {
		if (paramValue != null && !paramValue.isBlank()) {
			return paramValue;
		}
		String contentType = request.getContentType();
		if (contentType != null && contentType.toLowerCase(Locale.ROOT).startsWith(MediaType.APPLICATION_JSON_VALUE)) {
			byte[] bytes = readBoundedBody(request.getInputStream(), BrandingJsonCodec.MAX_THEME_JSON_BYTES + 1);
			if (bytes.length > BrandingJsonCodec.MAX_THEME_JSON_BYTES) {
				throw new IllegalArgumentException(
						"Theme configuration exceeds maximum size of " + BrandingJsonCodec.MAX_THEME_JSON_BYTES + " bytes");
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
