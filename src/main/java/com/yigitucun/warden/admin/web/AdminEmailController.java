package com.yigitucun.warden.admin.web;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.application.RenderedEmail;
import com.yigitucun.warden.email.application.TransactionalEmailTemplateService;
import com.yigitucun.warden.email.domain.EmailProviderType;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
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
@RequestMapping("/admin/realms/{realm}/email")
public class AdminEmailController {

	private static final Logger log = LoggerFactory.getLogger(AdminEmailController.class);
	private static final String HX_REQUEST_HEADER = "HX-Request";

	private final RealmService realmService;
	private final RealmSmtpService realmSmtpService;
	private final EmailSender emailSender;
	private final TransactionalEmailTemplateService emailTemplateService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminEmailController(
			RealmService realmService,
			RealmSmtpService realmSmtpService,
			EmailSender emailSender,
			TransactionalEmailTemplateService emailTemplateService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.realmSmtpService = realmSmtpService;
		this.emailSender = emailSender;
		this.emailTemplateService = emailTemplateService;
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
		RealmSmtpSettings settings = this.realmSmtpService.getOrDefaults(realm.id());
		AdminLayoutModel layout = this.layoutSupport.createLayout("email", realm.name(), authentication, csrfToken);

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("settings", settings);
		if (!model.containsAttribute("smtpErrorMessage")) {
			model.addAttribute("smtpErrorMessage", null);
		}
		if (!model.containsAttribute("smtpStatusMessage")) {
			model.addAttribute("smtpStatusMessage", null);
		}
		if (!model.containsAttribute("testRecipient")) {
			model.addAttribute("testRecipient", "");
		}
		if (!model.containsAttribute("testErrorMessage")) {
			model.addAttribute("testErrorMessage", null);
		}
		if (!model.containsAttribute("testStatusMessage")) {
			model.addAttribute("testStatusMessage", null);
		}
		return "pages/admin/email/settings";
	}

	@PostMapping
	public String save(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "enabled", defaultValue = "false") boolean enabled,
			@RequestParam(name = "providerType", defaultValue = "SMTP") String providerTypeRaw,
			@RequestParam(name = "providerRegion", defaultValue = "") String providerRegion,
			@RequestParam(name = "providerDomain", defaultValue = "") String providerDomain,
			@RequestParam(name = "apiKey", defaultValue = "") String apiKey,
			@RequestParam(name = "clearApiKey", defaultValue = "false") boolean clearApiKey,
			@RequestParam(name = "host", defaultValue = "") String host,
			@RequestParam(name = "port", defaultValue = "") String portRaw,
			@RequestParam(name = "username", defaultValue = "") String username,
			@RequestParam(name = "password", defaultValue = "") String password,
			@RequestParam(name = "clearPassword", defaultValue = "false") boolean clearPassword,
			@RequestParam(name = "fromAddress", defaultValue = "") String fromAddress,
			@RequestParam(name = "fromName", defaultValue = "") String fromName,
			@RequestParam(name = "starttlsEnabled", defaultValue = "false") boolean starttlsEnabled,
			@RequestParam(name = "sslEnabled", defaultValue = "false") boolean sslEnabled,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		try {
			EmailProviderType providerType = EmailProviderType.parse(providerTypeRaw);
			int port = (portRaw == null || portRaw.isBlank())
					? RealmSmtpSettings.DEFAULT_PORT
					: Integer.parseInt(portRaw.trim());
			RealmSmtpSettings saved = this.realmSmtpService.saveProviderSettings(
					realm.id(),
					enabled,
					providerType,
					providerRegion,
					providerDomain,
					apiKey,
					clearApiKey,
					host,
					port,
					username,
					password,
					clearPassword,
					fromAddress,
					fromName,
					starttlsEnabled,
					sslEnabled
			);
			String details = "provider=" + saved.providerType().name()
					+ ", enabled=" + saved.enabled()
					+ ", region=" + (saved.providerRegion() != null ? saved.providerRegion() : "-")
					+ ", host=" + (saved.effectiveSmtpHost() != null ? saved.effectiveSmtpHost() : "-")
					+ ", port=" + saved.port();
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.SMTP_SETTINGS_UPDATED,
					"REALM_SMTP",
					realm.id().toString(),
					request,
					details
			);
			String statusMessage = this.localizer.text("admin.email.status.saved");
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("email", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("settings", saved);
				model.addAttribute("smtpErrorMessage", null);
				model.addAttribute("smtpStatusMessage", statusMessage);
				return "pages/admin/email/smtpForm";
			}
			redirectAttributes.addFlashAttribute("smtpStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/email";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			RealmSmtpSettings current = this.realmSmtpService.getOrDefaults(realm.id());
			EmailProviderType submittedProvider;
			try {
				submittedProvider = EmailProviderType.parse(providerTypeRaw);
			}
			catch (IllegalArgumentException ignored) {
				submittedProvider = current.providerType();
			}
			int submittedPort = current.port();
			if (portRaw != null && !portRaw.isBlank()) {
				try {
					submittedPort = Integer.parseInt(portRaw.trim());
				}
				catch (NumberFormatException ignored) {
					submittedPort = current.port();
				}
			}
			boolean sameProvider = submittedProvider == current.providerType();
			RealmSmtpSettings submittedSettings = new RealmSmtpSettings(
					realm.id(),
					enabled,
					submittedProvider,
					providerRegion,
					providerDomain,
					sameProvider ? current.apiKeyEncrypted() : null,
					host,
					submittedPort,
					username,
					sameProvider ? current.encryptedPassword() : null,
					fromAddress,
					fromName,
					starttlsEnabled,
					sslEnabled,
					current.updatedAt()
			);
			String errorMessage = this.localizer.text("admin.email.error.invalid");
			AdminLayoutModel layout = this.layoutSupport.createLayout("email", realm.name(), authentication, csrfToken);
			model.addAttribute("layout", layout);
			model.addAttribute("realm", realm);
			model.addAttribute("settings", submittedSettings);
			model.addAttribute("smtpErrorMessage", errorMessage);
			model.addAttribute("smtpStatusMessage", null);
			if (isHtmxRequest(hxRequest)) {
				return "pages/admin/email/smtpForm";
			}
			model.addAttribute("testRecipient", "");
			model.addAttribute("testErrorMessage", null);
			model.addAttribute("testStatusMessage", null);
			return "pages/admin/email/settings";
		}
	}

	@PostMapping("/test")
	public String sendTest(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "recipient", defaultValue = "") String recipient,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		String trimmedRecipient = recipient.trim();
		if (!RealmSmtpService.isValidEmail(trimmedRecipient)) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.localizer.text("admin.email.error.recipientInvalid");
			return renderTestResult(realm, trimmedRecipient, errorMessage, null, hxRequest, authentication, csrfToken, model);
		}

		try {
			RenderedEmail rendered = this.emailTemplateService.renderTestEmail(realm.name(), realm.displayName());
			this.emailSender.send(
					realm.id(),
					trimmedRecipient,
					rendered.subject(),
					rendered.plainTextBody(),
					rendered.htmlBody()
			);

			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.SMTP_TEST_EMAIL_SENT,
					"REALM_SMTP",
					realm.id().toString(),
					request,
					trimmedRecipient
			);
			String statusMessage = this.localizer.text("admin.email.status.testSent", trimmedRecipient);
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("email", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("testRecipient", trimmedRecipient);
				model.addAttribute("testErrorMessage", null);
				model.addAttribute("testStatusMessage", statusMessage);
				return "pages/admin/email/testEmailForm";
			}
			redirectAttributes.addFlashAttribute("testStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/email";
		}
		catch (EmailDeliveryException ex) {
			RealmSmtpSettings settings = this.realmSmtpService.getOrDefaults(realm.id());
			if (settings.providerType().isSmtp()) {
				log.warn(
						"Test email failed for realm {} (provider={}, enabled={}, host={}, port={}): {} - {}",
						realm.name(),
						settings.providerType().name(),
						settings.enabled(),
						settings.effectiveSmtpHost(),
						settings.port(),
						ex.getClass().getSimpleName(),
						ex.getMessage()
				);
			}
			else {
				log.warn(
						"Test email failed for realm {} (provider={}, enabled={}, region={}): {} - {}",
						realm.name(),
						settings.providerType().name(),
						settings.enabled(),
						settings.providerRegion(),
						ex.getClass().getSimpleName(),
						ex.getMessage()
				);
			}
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.localizer.text("admin.email.error.sendFailed");
			return renderTestResult(realm, trimmedRecipient, errorMessage, null, hxRequest, authentication, csrfToken, model);
		}
	}

	private String renderTestResult(
			Realm realm,
			String testRecipient,
			String testErrorMessage,
			String testStatusMessage,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("email", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("testRecipient", testRecipient);
		model.addAttribute("testErrorMessage", testErrorMessage);
		model.addAttribute("testStatusMessage", testStatusMessage);
		if (isHtmxRequest(hxRequest)) {
			return "pages/admin/email/testEmailForm";
		}
		model.addAttribute("settings", this.realmSmtpService.getOrDefaults(realm.id()));
		model.addAttribute("smtpErrorMessage", null);
		model.addAttribute("smtpStatusMessage", null);
		return "pages/admin/email/settings";
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
