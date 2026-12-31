package com.yigitucun.warden.admin.web;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.application.RealmBrandingUpdate;
import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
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
		if (!model.containsAttribute("brandingErrorMessage")) {
			model.addAttribute("brandingErrorMessage", null);
		}
		if (!model.containsAttribute("brandingStatusMessage")) {
			model.addAttribute("brandingStatusMessage", null);
		}
		return "pages/admin/branding/settings";
	}

	@PostMapping
	public String save(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "displayName", defaultValue = "") String displayName,
			@RequestParam(name = "logoUrl", defaultValue = "") String logoUrl,
			@RequestParam(name = "logoDarkUrl", defaultValue = "") String logoDarkUrl,
			@RequestParam(name = "faviconUrl", defaultValue = "") String faviconUrl,
			@RequestParam(name = "primaryColorLight", defaultValue = "") String primaryColorLight,
			@RequestParam(name = "primaryColorDark", defaultValue = "") String primaryColorDark,
			@RequestParam(name = "pageBgLight", defaultValue = "") String pageBgLight,
			@RequestParam(name = "pageBgDark", defaultValue = "") String pageBgDark,
			@RequestParam(name = "cardBgLight", defaultValue = "") String cardBgLight,
			@RequestParam(name = "cardBgDark", defaultValue = "") String cardBgDark,
			@RequestParam(name = "borderRadius", defaultValue = "") String borderRadius,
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
		RealmBrandingUpdate update = new RealmBrandingUpdate(
				displayName,
				logoUrl,
				logoDarkUrl,
				faviconUrl,
				primaryColorLight,
				primaryColorDark,
				pageBgLight,
				pageBgDark,
				cardBgLight,
				cardBgDark,
				borderRadius,
				supportUrl,
				privacyUrl,
				termsUrl,
				footerText,
				existing.themeConfig(),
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
					emptyToNull(primaryColorLight),
					emptyToNull(primaryColorDark),
					emptyToNull(pageBgLight),
					emptyToNull(pageBgDark),
					emptyToNull(cardBgLight),
					emptyToNull(cardBgDark),
					emptyToNull(borderRadius),
					emptyToNull(supportUrl),
					emptyToNull(privacyUrl),
					emptyToNull(termsUrl),
					emptyToNull(footerText),
					null
			);
			String errorMessage = ex.getMessage() != null && !ex.getMessage().isBlank()
					? ex.getMessage()
					: this.localizer.text("admin.branding.error.invalid");
			AdminLayoutModel layout = this.layoutSupport.createLayout("branding", realm.name(), authentication, csrfToken);
			model.addAttribute("layout", layout);
			model.addAttribute("realm", realm);
			model.addAttribute("branding", submitted);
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
