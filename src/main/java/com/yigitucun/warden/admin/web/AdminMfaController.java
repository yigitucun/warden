package com.yigitucun.warden.admin.web;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.MfaPolicy;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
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
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
public class AdminMfaController {

	private static final String ACTIVE_NAV = "mfa";
	private static final String CRUMB_SECURITY = "admin.mfa.breadcrumb.security";
	private static final String CRUMB_MFA = "admin.nav.mfa";

	private final RealmService realmService;
	private final RealmSmtpService realmSmtpService;
	private final EmailMfaService emailMfaService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminMfaController(
			RealmService realmService,
			RealmSmtpService realmSmtpService,
			EmailMfaService emailMfaService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.realmSmtpService = realmSmtpService;
		this.emailMfaService = emailMfaService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	@GetMapping("/admin/mfa")
	public String redirectOverviewToActiveRealm(Authentication authentication) {
		String activeRealm = this.layoutSupport.resolveActiveRealmName(authentication);
		return "redirect:/admin/realms/" + activeRealm + "/mfa";
	}

	@GetMapping("/admin/realms/{realm}/mfa")
	public String overview(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		populateOverviewModel(model, realm, authentication, csrfToken, realm.mfaPolicy(), null, null);
		return "pages/admin/mfa/overview";
	}

	@PostMapping("/admin/realms/{realm}/mfa/policy")
	public String updatePolicy(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "mfaPolicy", defaultValue = "NEVER") String mfaPolicyRaw,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		MfaPolicy policy;
		try {
			policy = MfaPolicy.parse(mfaPolicyRaw);
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateOverviewModel(
					model,
					realm,
					authentication,
					csrfToken,
					realm.mfaPolicy(),
					this.localizer.text("admin.mfa.error.invalidPolicy"),
					null
			);
			return "pages/admin/mfa/overview";
		}

		// Self-lockout guardrail: prevent an admin from requiring MFA in their own realm without an enrolled factor.
		if (policy == MfaPolicy.ALWAYS
				&& authentication != null
				&& authentication.getPrincipal() instanceof WardenUserDetails actingAdmin
				&& realm.id().equals(actingAdmin.getRealmId())
				&& !this.emailMfaService.hasAnyEnrolledMfaFactor(realm, actingAdmin.getUserId())) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateOverviewModel(
					model,
					realm,
					authentication,
					csrfToken,
					realm.mfaPolicy(),
					this.localizer.text("admin.mfa.error.selfLockout"),
					"/realms/" + realm.name() + "/account/security"
			);
			return "pages/admin/mfa/overview";
		}

		Realm saved = this.realmService.updateMfaPolicy(realm.id(), policy);
		recordAudit(
				saved,
				authentication,
				AuditAction.MFA_POLICY_UPDATED,
				request,
				"policy=" + saved.mfaPolicy().name()
		);

		redirectAttributes.addFlashAttribute("statusMessage", this.localizer.text("admin.mfa.status.policySaved"));
		return "redirect:/admin/realms/" + saved.name() + "/mfa";
	}

	@GetMapping("/admin/realms/{realm}/mfa/email")
	public String emailMfaForm(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		boolean emailProviderEnabled = this.realmSmtpService.getOrDefaults(realm.id()).enabled();
		populateEmailModel(
				model,
				realm,
				authentication,
				csrfToken,
				realm.emailMfaEnabled(),
				Integer.toString(realm.emailMfaCodeLength()),
				Integer.toString(realm.emailMfaCodeLifetimeMinutes()),
				emailProviderEnabled,
				null,
				false,
				Map.of()
		);
		return "pages/admin/mfa/email";
	}

	@PostMapping("/admin/realms/{realm}/mfa/email")
	public String updateEmailMfa(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "emailMfaEnabled", defaultValue = "false") boolean emailMfaEnabled,
			@RequestParam(name = "emailMfaCodeLength", defaultValue = "") String codeLengthRaw,
			@RequestParam(name = "emailMfaCodeLifetimeMinutes", defaultValue = "") String codeLifetimeRaw,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		boolean emailProviderEnabled = this.realmSmtpService.getOrDefaults(realm.id()).enabled();
		Map<String, String> fieldErrors = new LinkedHashMap<>();

		Integer codeLength = parseIntInRange(
				codeLengthRaw,
				Realm.MIN_EMAIL_MFA_CODE_LENGTH,
				Realm.MAX_EMAIL_MFA_CODE_LENGTH,
				"emailMfaCodeLength",
				"admin.mfa.email.error.codeLengthRange",
				fieldErrors
		);
		Integer codeLifetime = parseIntInRange(
				codeLifetimeRaw,
				Realm.MIN_EMAIL_MFA_CODE_LIFETIME_MINUTES,
				Realm.MAX_EMAIL_MFA_CODE_LIFETIME_MINUTES,
				"emailMfaCodeLifetimeMinutes",
				"admin.mfa.email.error.codeLifetimeRange",
				fieldErrors
		);

		boolean providerMissingError = false;
		String errorMessage = null;
		if (emailMfaEnabled && !emailProviderEnabled) {
			providerMissingError = true;
			errorMessage = this.localizer.text("admin.mfa.email.error.providerNotEnabled");
		}
		else if (!fieldErrors.isEmpty()) {
			errorMessage = this.localizer.text("admin.mfa.email.error.validation");
		}

		if (providerMissingError || !fieldErrors.isEmpty()) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateEmailModel(
					model,
					realm,
					authentication,
					csrfToken,
					emailMfaEnabled,
					codeLengthRaw,
					codeLifetimeRaw,
					emailProviderEnabled,
					errorMessage,
					providerMissingError,
					fieldErrors
			);
			return "pages/admin/mfa/email";
		}

		Realm saved = this.realmService.updateEmailMfaConfig(
				realm.id(),
				emailMfaEnabled,
				codeLength,
				codeLifetime
		);
		recordAudit(
				saved,
				authentication,
				AuditAction.EMAIL_MFA_CONFIG_UPDATED,
				request,
				"enabled=" + saved.emailMfaEnabled()
						+ ",codeLength=" + saved.emailMfaCodeLength()
						+ ",codeLifetimeMinutes=" + saved.emailMfaCodeLifetimeMinutes()
		);

		redirectAttributes.addFlashAttribute("statusMessage", this.localizer.text("admin.mfa.email.status.saved"));
		return "redirect:/admin/realms/" + saved.name() + "/mfa/email";
	}

	private void populateOverviewModel(
			Model model,
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			MfaPolicy selectedPolicy,
			String errorMessage,
			String selfLockoutSecurityUrl
	) {
		List<AdminBreadcrumbItem> breadcrumbs = List.of(
				new AdminBreadcrumbItem(CRUMB_SECURITY, null),
				new AdminBreadcrumbItem(CRUMB_MFA, null)
		);
		AdminLayoutModel layout = this.layoutSupport.createLayout(ACTIVE_NAV, realm.name(), authentication, csrfToken, breadcrumbs);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("selectedPolicy", selectedPolicy);
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("selfLockoutSecurityUrl", selfLockoutSecurityUrl);
	}

	private void populateEmailModel(
			Model model,
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			boolean emailMfaEnabled,
			String codeLength,
			String codeLifetimeMinutes,
			boolean emailProviderEnabled,
			String errorMessage,
			boolean providerMissingError,
			Map<String, String> fieldErrors
	) {
		List<AdminBreadcrumbItem> breadcrumbs = List.of(
				new AdminBreadcrumbItem(CRUMB_SECURITY, null),
				new AdminBreadcrumbItem(CRUMB_MFA, "/admin/realms/" + realm.name() + "/mfa"),
				new AdminBreadcrumbItem("admin.mfa.email.title", null)
		);
		AdminLayoutModel layout = this.layoutSupport.createLayout(ACTIVE_NAV, realm.name(), authentication, csrfToken, breadcrumbs);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("emailMfaEnabled", emailMfaEnabled);
		model.addAttribute("emailMfaCodeLength", codeLength);
		model.addAttribute("emailMfaCodeLifetimeMinutes", codeLifetimeMinutes);
		model.addAttribute("emailProviderEnabled", emailProviderEnabled);
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("providerMissingError", providerMissingError);
		model.addAttribute("fieldErrors", fieldErrors);
	}

	private Integer parseIntInRange(
			String raw,
			int min,
			int max,
			String fieldName,
			String messageKey,
			Map<String, String> fieldErrors
	) {
		if (raw == null || raw.isBlank()) {
			fieldErrors.put(fieldName, this.localizer.text(messageKey, min, max));
			return null;
		}
		try {
			int value = Integer.parseInt(raw.trim());
			if (value < min || value > max) {
				fieldErrors.put(fieldName, this.localizer.text(messageKey, min, max));
				return null;
			}
			return value;
		}
		catch (NumberFormatException ex) {
			fieldErrors.put(fieldName, this.localizer.text(messageKey, min, max));
			return null;
		}
	}

	private void recordAudit(
			Realm realm,
			Authentication authentication,
			AuditAction action,
			HttpServletRequest request,
			String details
	) {
		java.util.UUID actorId = authentication != null && authentication.getPrincipal() instanceof WardenUserDetails wd
				? wd.getUserId()
				: null;
		String actorUsername = authentication != null ? authentication.getName() : null;
		this.auditLogService.record(
				realm.id(),
				actorId,
				actorUsername,
				action,
				"REALM",
				realm.id().toString(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				details
		);
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

}
