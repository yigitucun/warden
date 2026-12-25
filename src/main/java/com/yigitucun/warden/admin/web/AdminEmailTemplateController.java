package com.yigitucun.warden.admin.web;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.application.EmailTemplateService.RenderedTemplateResult;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.email.domain.RealmEmailTemplate;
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
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
public class AdminEmailTemplateController {

	private static final String ACTIVE_NAV = "email-templates";
	private static final String CRUMB_CONFIGURATION = "admin.nav.section.configuration";
	private static final String CRUMB_EMAIL_TEMPLATES = "admin.nav.emailTemplates";

	private final RealmService realmService;
	private final EmailTemplateService emailTemplateService;
	private final RealmSmtpService realmSmtpService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminEmailTemplateController(
			RealmService realmService,
			EmailTemplateService emailTemplateService,
			RealmSmtpService realmSmtpService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.emailTemplateService = emailTemplateService;
		this.realmSmtpService = realmSmtpService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	@GetMapping("/admin/email-templates")
	public String redirectListToActiveRealm(Authentication authentication) {
		String activeRealm = this.layoutSupport.resolveActiveRealmName(authentication);
		return "redirect:/admin/realms/" + activeRealm + "/email-templates";
	}

	@GetMapping("/admin/email-templates/{templateKey}")
	public String redirectDetailToActiveRealm(
			@PathVariable("templateKey") String templateKeyRaw,
			Authentication authentication
	) {
		EmailTemplateKey key = parseTemplateKeyOrNotFound(templateKeyRaw);
		String activeRealm = this.layoutSupport.resolveActiveRealmName(authentication);
		return "redirect:/admin/realms/" + activeRealm + "/email-templates/" + key.name();
	}

	@GetMapping("/admin/realms/{realm}/email-templates")
	public String list(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		List<RealmEmailTemplate> templates = this.emailTemplateService.listByRealm(realm.id());
		boolean smtpEnabled = this.realmSmtpService.getOrDefaults(realm.id()).enabled();
		List<AdminBreadcrumbItem> breadcrumbs = List.of(
				new AdminBreadcrumbItem(CRUMB_CONFIGURATION, null),
				new AdminBreadcrumbItem(CRUMB_EMAIL_TEMPLATES, null)
		);
		AdminLayoutModel layout = this.layoutSupport.createLayout(
				ACTIVE_NAV, realm.name(), authentication, csrfToken, breadcrumbs);

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("templates", templates);
		model.addAttribute("smtpEnabled", smtpEnabled);
		return "pages/admin/emailtemplates/list";
	}

	@GetMapping("/admin/realms/{realm}/email-templates/{templateKey}")
	public String detail(
			@PathVariable("realm") String realmName,
			@PathVariable("templateKey") String templateKeyRaw,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		EmailTemplateKey key = parseTemplateKeyOrNotFound(templateKeyRaw);
		RealmEmailTemplate template = this.emailTemplateService.getOrDefault(realm.id(), key);
		String lifetimeValue = template.urlLifetimeSeconds() != null
				? Integer.toString(template.urlLifetimeSeconds())
				: (key.defaultUrlLifetimeSeconds() != null ? Integer.toString(key.defaultUrlLifetimeSeconds()) : "");

		populateDetailModel(
				model,
				realm,
				key,
				authentication,
				csrfToken,
				template.enabled(),
				template.fromAddress(),
				template.subject(),
				template.bodyHtml(),
				template.bodyText(),
				template.redirectUrl() != null ? template.redirectUrl() : "",
				lifetimeValue,
				null,
				Map.of(),
				"",
				false,
				null
		);
		return "pages/admin/emailtemplates/detail";
	}

	@PostMapping("/admin/realms/{realm}/email-templates/{templateKey}")
	public String save(
			@PathVariable("realm") String realmName,
			@PathVariable("templateKey") String templateKeyRaw,
			@RequestParam(name = "enabled", defaultValue = "false") boolean enabled,
			@RequestParam(name = "fromAddress", defaultValue = "") String fromAddress,
			@RequestParam(name = "subject", defaultValue = "") String subject,
			@RequestParam(name = "bodyHtml", defaultValue = "") String bodyHtml,
			@RequestParam(name = "bodyText", defaultValue = "") String bodyText,
			@RequestParam(name = "redirectUrl", defaultValue = "") String redirectUrl,
			@RequestParam(name = "urlLifetimeSeconds", required = false) String urlLifetimeRaw,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		EmailTemplateKey key = parseTemplateKeyOrNotFound(templateKeyRaw);
		Map<String, String> fieldErrors = new LinkedHashMap<>();

		Integer parsedLifetime = null;
		String lifetimeDisplay = urlLifetimeRaw != null ? urlLifetimeRaw.trim() : "";
		if (key.supportsLinkSettings()) {
			if (lifetimeDisplay.isEmpty()) {
				parsedLifetime = key.defaultUrlLifetimeSeconds();
				lifetimeDisplay = parsedLifetime != null ? Integer.toString(parsedLifetime) : "";
			}
			else {
				try {
					parsedLifetime = Integer.parseInt(lifetimeDisplay);
					if (parsedLifetime < RealmEmailTemplate.MIN_URL_LIFETIME_SECONDS
							|| parsedLifetime > RealmEmailTemplate.MAX_URL_LIFETIME_SECONDS) {
						fieldErrors.put("urlLifetimeSeconds", this.localizer.text(
								"admin.emailTemplates.error.lifetimeRange",
								RealmEmailTemplate.MIN_URL_LIFETIME_SECONDS,
								RealmEmailTemplate.MAX_URL_LIFETIME_SECONDS
						));
					}
				}
				catch (NumberFormatException ex) {
					fieldErrors.put("urlLifetimeSeconds", this.localizer.text(
							"admin.emailTemplates.error.lifetimeInvalid"));
				}
			}
		}

		if (!fieldErrors.isEmpty()) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateDetailModel(
					model, realm, key, authentication, csrfToken,
					enabled, fromAddress, subject, bodyHtml, bodyText, redirectUrl, lifetimeDisplay,
					this.localizer.text("admin.emailTemplates.error.validation"),
					fieldErrors,
					"", false, null
			);
			return "pages/admin/emailtemplates/detail";
		}

		try {
			RealmEmailTemplate saved = this.emailTemplateService.updateTemplate(
					realm.id(),
					key,
					enabled,
					fromAddress,
					subject,
					bodyHtml,
					bodyText,
					redirectUrl,
					parsedLifetime
			);
			String details = "template=" + key.name()
					+ ", enabled=" + saved.enabled()
					+ ", customFrom=" + (!saved.fromAddress().isBlank())
					+ ", redirectConfigured=" + (saved.redirectUrl() != null && !saved.redirectUrl().isBlank())
					+ (saved.urlLifetimeSeconds() != null ? ", urlLifetimeSeconds=" + saved.urlLifetimeSeconds() : "");
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.EMAIL_TEMPLATE_UPDATED,
					"EMAIL_TEMPLATE",
					key.name(),
					request,
					details
			);
			redirectAttributes.addFlashAttribute(
					"statusMessage",
					this.localizer.text("admin.emailTemplates.status.saved")
			);
			return "redirect:/admin/realms/" + realm.name() + "/email-templates/" + key.name();
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateDetailModel(
					model, realm, key, authentication, csrfToken,
					enabled, fromAddress, subject, bodyHtml, bodyText, redirectUrl, lifetimeDisplay,
					ex.getMessage(),
					fieldErrors,
					"", false, null
			);
			return "pages/admin/emailtemplates/detail";
		}
	}

	@PostMapping("/admin/realms/{realm}/email-templates/{templateKey}/reset")
	public String reset(
			@PathVariable("realm") String realmName,
			@PathVariable("templateKey") String templateKeyRaw,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		EmailTemplateKey key = parseTemplateKeyOrNotFound(templateKeyRaw);
		this.emailTemplateService.resetToDefault(realm.id(), key);
		this.auditLogService.recordForActor(
				realm.id(),
				authentication,
				AuditAction.EMAIL_TEMPLATE_RESET,
				"EMAIL_TEMPLATE",
				key.name(),
				request,
				"template=" + key.name()
		);
		redirectAttributes.addFlashAttribute(
				"statusMessage",
				this.localizer.text("admin.emailTemplates.status.reset")
		);
		return "redirect:/admin/realms/" + realm.name() + "/email-templates/" + key.name();
	}

	@PostMapping("/admin/realms/{realm}/email-templates/{templateKey}/test")
	public String sendTest(
			@PathVariable("realm") String realmName,
			@PathVariable("templateKey") String templateKeyRaw,
			@RequestParam(name = "recipient", defaultValue = "") String recipient,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		EmailTemplateKey key = parseTemplateKeyOrNotFound(templateKeyRaw);
		String trimmedRecipient = recipient.trim();
		if (!RealmSmtpService.isValidEmail(trimmedRecipient)) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			RealmEmailTemplate template = this.emailTemplateService.getOrDefault(realm.id(), key);
			populateDetailModel(
					model, realm, key, authentication, csrfToken,
					template.enabled(), template.fromAddress(), template.subject(),
					template.bodyHtml(), template.bodyText(),
					template.redirectUrl() != null ? template.redirectUrl() : "",
					template.urlLifetimeSeconds() != null ? Integer.toString(template.urlLifetimeSeconds()) : "",
					null, Map.of(),
					trimmedRecipient,
					true,
					this.localizer.text("admin.email.error.recipientInvalid")
			);
			return "pages/admin/emailtemplates/detail";
		}

		try {
			this.emailTemplateService.sendTestEmail(realm, key, trimmedRecipient);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.EMAIL_TEMPLATE_TEST_SENT,
					"EMAIL_TEMPLATE",
					key.name(),
					request,
					"template=" + key.name() + ", recipient=" + trimmedRecipient
			);
			redirectAttributes.addFlashAttribute(
					"statusMessage",
					this.localizer.text("admin.emailTemplates.status.testSent", trimmedRecipient)
			);
			return "redirect:/admin/realms/" + realm.name() + "/email-templates/" + key.name();
		}
		catch (EmailDeliveryException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			boolean smtpEnabled = this.realmSmtpService.getOrDefaults(realm.id()).enabled();
			String errorKey = smtpEnabled
					? "admin.email.error.sendFailed"
					: "admin.emailTemplates.error.smtpDisabledForTest";
			RealmEmailTemplate template = this.emailTemplateService.getOrDefault(realm.id(), key);
			populateDetailModel(
					model, realm, key, authentication, csrfToken,
					template.enabled(), template.fromAddress(), template.subject(),
					template.bodyHtml(), template.bodyText(),
					template.redirectUrl() != null ? template.redirectUrl() : "",
					template.urlLifetimeSeconds() != null ? Integer.toString(template.urlLifetimeSeconds()) : "",
					null, Map.of(),
					trimmedRecipient,
					true,
					this.localizer.text(errorKey)
			);
			return "pages/admin/emailtemplates/detail";
		}
	}

	@PostMapping("/admin/realms/{realm}/email-templates/{templateKey}/preview")
	public String preview(
			@PathVariable("realm") String realmName,
			@PathVariable("templateKey") String templateKeyRaw,
			@RequestParam(name = "fromAddress", defaultValue = "") String fromAddress,
			@RequestParam(name = "subject", defaultValue = "") String subject,
			@RequestParam(name = "bodyHtml", defaultValue = "") String bodyHtml,
			@RequestParam(name = "bodyText", defaultValue = "") String bodyText,
			@RequestParam(name = "urlLifetimeSeconds", required = false) String urlLifetimeRaw,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		EmailTemplateKey key = parseTemplateKeyOrNotFound(templateKeyRaw);
		Integer parsedLifetime = null;
		if (urlLifetimeRaw != null && !urlLifetimeRaw.isBlank()) {
			try {
				parsedLifetime = Integer.parseInt(urlLifetimeRaw.trim());
			}
			catch (NumberFormatException ignored) {
				parsedLifetime = key.defaultUrlLifetimeSeconds();
			}
		}
		RenderedTemplateResult preview = this.emailTemplateService.renderPreview(
				realm, key, fromAddress, subject, bodyHtml, bodyText, parsedLifetime);
		model.addAttribute("preview", preview);
		model.addAttribute("templateKey", key);
		return "pages/admin/emailtemplates/preview";
	}

	private void populateDetailModel(
			Model model,
			Realm realm,
			EmailTemplateKey key,
			Authentication authentication,
			CsrfToken csrfToken,
			boolean enabled,
			String fromAddress,
			String subject,
			String bodyHtml,
			String bodyText,
			String redirectUrl,
			String urlLifetimeSeconds,
			String errorMessage,
			Map<String, String> fieldErrors,
			String testRecipient,
			boolean openTestDialog,
			String testErrorMessage
	) {
		boolean smtpEnabled = this.realmSmtpService.getOrDefaults(realm.id()).enabled();
		List<AdminBreadcrumbItem> breadcrumbs = List.of(
				new AdminBreadcrumbItem(CRUMB_CONFIGURATION, null),
				new AdminBreadcrumbItem(CRUMB_EMAIL_TEMPLATES, "/admin/realms/" + realm.name() + "/email-templates"),
				new AdminBreadcrumbItem(key.titleKey(), null)
		);
		AdminLayoutModel layout = this.layoutSupport.createLayout(
				ACTIVE_NAV, realm.name(), authentication, csrfToken, breadcrumbs);
		RenderedTemplateResult initialPreview = this.emailTemplateService.renderPreview(
				realm, key, fromAddress, subject, bodyHtml, bodyText, parseLifetimeQuietly(key, urlLifetimeSeconds));

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("templateKey", key);
		model.addAttribute("smtpEnabled", smtpEnabled);
		model.addAttribute("enabled", enabled);
		model.addAttribute("fromAddress", fromAddress != null ? fromAddress : "");
		model.addAttribute("subject", subject != null ? subject : "");
		model.addAttribute("bodyHtml", bodyHtml != null ? bodyHtml : "");
		model.addAttribute("bodyText", bodyText != null ? bodyText : "");
		model.addAttribute("redirectUrl", redirectUrl != null ? redirectUrl : "");
		model.addAttribute("urlLifetimeSeconds", urlLifetimeSeconds != null ? urlLifetimeSeconds : "");
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("fieldErrors", fieldErrors != null ? fieldErrors : Map.of());
		model.addAttribute("testRecipient", testRecipient != null ? testRecipient : "");
		model.addAttribute("openTestDialog", openTestDialog);
		model.addAttribute("testErrorMessage", testErrorMessage);
		model.addAttribute("preview", initialPreview);
		if (!model.containsAttribute("statusMessage")) {
			model.addAttribute("statusMessage", null);
		}
	}

	private static Integer parseLifetimeQuietly(EmailTemplateKey key, String raw) {
		if (!key.supportsLinkSettings()) {
			return null;
		}
		if (raw != null && !raw.isBlank()) {
			try {
				return Integer.parseInt(raw.trim());
			}
			catch (NumberFormatException ignored) {
				// Fallback to factory default
			}
		}
		return key.defaultUrlLifetimeSeconds();
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private static EmailTemplateKey parseTemplateKeyOrNotFound(String raw) {
		return EmailTemplateKey.parse(raw)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Email template not found"));
	}

}
