package com.yigitucun.warden.admin.web;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.realm.application.RealmAlreadyExistsException;
import com.yigitucun.warden.realmconfig.application.RealmConfigCodec;
import com.yigitucun.warden.realmconfig.application.RealmConfigException;
import com.yigitucun.warden.realmconfig.application.RealmExportFormat;
import com.yigitucun.warden.realmconfig.application.RealmExportService;
import com.yigitucun.warden.realmconfig.application.RealmImportService;
import com.yigitucun.warden.realmconfig.application.RealmImportStrategy;
import com.yigitucun.warden.realmconfig.application.RealmImportSummary;
import com.yigitucun.warden.realmconfig.application.RealmStatusChangeForbiddenException;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.AccessMode;
import com.yigitucun.warden.realm.domain.AccountLinkingMode;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.domain.SubFormat;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.CacheControl;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
@RequestMapping("/admin/realms")
public class AdminRealmController {

	private static final String HX_REQUEST_HEADER = "HX-Request";
	private static final String HX_REDIRECT_HEADER = "HX-Redirect";

	private final RealmService realmService;
	private final RealmExportService realmExportService;
	private final RealmImportService realmImportService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;
	private final @Nullable RealmSmtpService realmSmtpService;

	@Autowired
	public AdminRealmController(
			RealmService realmService,
			RealmExportService realmExportService,
			RealmImportService realmImportService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer,
			@Nullable RealmSmtpService realmSmtpService
	) {
		this.realmService = realmService;
		this.realmExportService = realmExportService;
		this.realmImportService = realmImportService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
		this.realmSmtpService = realmSmtpService;
	}

	public AdminRealmController(
			RealmService realmService,
			RealmExportService realmExportService,
			RealmImportService realmImportService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this(realmService, realmExportService, realmImportService, auditLogService, layoutSupport, localizer, null);
	}

	@GetMapping
	public String list(
			@RequestParam(name = "realm", required = false) String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("realms", realmName, authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realms", this.layoutSupport.listAccessibleRealms(authentication));
		return "pages/admin/realms/list";
	}

	@GetMapping("/search")
	public String searchSwitcherRealms(
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "limit", defaultValue = "20") int limit,
			@RequestParam(name = "active", defaultValue = "") String activeRealmName,
			Authentication authentication,
			Model model
	) {
		String trimmedQuery = query.trim();
		int effectiveLimit = Math.clamp(limit <= 0 ? RealmService.DEFAULT_SEARCH_LIMIT : limit, 1, 50);
		java.util.List<com.yigitucun.warden.realm.domain.RealmSearchSummary> matched = this.layoutSupport.searchAccessibleRealms(
				authentication, trimmedQuery, effectiveLimit);
		model.addAttribute("realms", matched);
		model.addAttribute("activeRealmName", activeRealmName.trim());
		model.addAttribute("searchQuery", trimmedQuery);
		model.addAttribute("hasMoreRealms", matched.size() >= effectiveLimit);
		return "pages/admin/realms/switcherOptions";
	}

	@GetMapping("/new")
	public String createForm(
			@RequestParam(name = "realm", required = false) String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("realms", realmName, authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("name", "");
		model.addAttribute("displayName", "");
		model.addAttribute("errorMessage", null);
		return "pages/admin/realms/create";
	}

	@PostMapping
	public String create(
			@RequestParam(name = "name", defaultValue = "") String name,
			@RequestParam(name = "displayName", defaultValue = "") String displayName,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		String trimmedName = name.trim();
		try {
			Realm created = this.realmService.create(trimmedName, displayName);
			this.auditLogService.recordForActor(
					created.id(), authentication, AuditAction.REALM_CREATED, "REALM", created.id().toString(), request, created.name());
			String redirectTarget = "/admin/realms/" + created.name();
			if (isHtmxRequest(hxRequest)) {
				response.setHeader(HX_REDIRECT_HEADER, redirectTarget);
				populateCreateModel(model, authentication, csrfToken, created.name(), created.displayName(), null);
				return "pages/admin/realms/createForm";
			}
			return "redirect:" + redirectTarget;
		}
		catch (RealmAlreadyExistsException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.localizer.text("admin.realms.error.alreadyExists", trimmedName);
			populateCreateModel(model, authentication, csrfToken, trimmedName, displayName, errorMessage);
			return isHtmxRequest(hxRequest) ? "pages/admin/realms/createForm" : "pages/admin/realms/create";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveCreateValidationError(trimmedName, displayName);
			populateCreateModel(model, authentication, csrfToken, trimmedName, displayName, errorMessage);
			return isHtmxRequest(hxRequest) ? "pages/admin/realms/createForm" : "pages/admin/realms/create";
		}
	}

	@GetMapping("/{name}")
	public String detail(
			@PathVariable("name") String name,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(name);
		AdminLayoutModel layout = this.layoutSupport.createLayout("realm-settings", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("displayName", realm.displayName());
		if (!model.containsAttribute("editErrorMessage")) {
			model.addAttribute("editErrorMessage", null);
		}
		if (!model.containsAttribute("editStatusMessage")) {
			model.addAttribute("editStatusMessage", null);
		}
		if (!model.containsAttribute("policyErrorMessage")) {
			model.addAttribute("policyErrorMessage", null);
		}
		if (!model.containsAttribute("policyStatusMessage")) {
			model.addAttribute("policyStatusMessage", null);
		}
		if (!model.containsAttribute("selfServiceStatusMessage")) {
			model.addAttribute("selfServiceStatusMessage", null);
		}
		if (!model.containsAttribute("selfServiceErrorMessage")) {
			model.addAttribute("selfServiceErrorMessage", null);
		}
		model.addAttribute("emailProviderEnabled", isEmailProviderEnabled(realm));
		if (!model.containsAttribute("statusErrorMessage")) {
			model.addAttribute("statusErrorMessage", null);
		}
		if (!model.containsAttribute("statusUpdateMessage")) {
			model.addAttribute("statusUpdateMessage", null);
		}
		if (!model.containsAttribute("deleteErrorMessage")) {
			model.addAttribute("deleteErrorMessage", null);
		}
		if (!model.containsAttribute("importErrorMessage")) {
			model.addAttribute("importErrorMessage", null);
		}
		if (!model.containsAttribute("importStatusMessage")) {
			model.addAttribute("importStatusMessage", null);
		}
		if (!model.containsAttribute("selectedImportStrategy")) {
			model.addAttribute("selectedImportStrategy", RealmImportStrategy.SKIP_EXISTING.name());
		}
		return "pages/admin/realms/detail";
	}

	@GetMapping("/{name}/export")
	public ResponseEntity<byte[]> exportConfig(
			@PathVariable("name") String name,
			@RequestParam(name = "format", defaultValue = "json") String format,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = getRealmOrNotFound(name);
		RealmExportFormat exportFormat;
		try {
			exportFormat = RealmExportFormat.parse(format);
		}
		catch (RealmConfigException ex) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, ex.getMessage(), ex);
		}

		String payload = this.realmExportService.export(realm.id(), exportFormat);
		this.auditLogService.recordForActor(
				realm.id(),
				authentication,
				AuditAction.REALM_EXPORTED,
				"REALM",
				realm.id().toString(),
				request,
				exportFormat.key()
		);

		ContentDisposition disposition = ContentDisposition.attachment()
				.filename(realm.name() + "-realm" + exportFormat.fileExtension(), StandardCharsets.UTF_8)
				.build();

		return ResponseEntity.ok()
				.contentType(MediaType.parseMediaType(exportFormat.contentType()))
				.cacheControl(CacheControl.noStore())
				.header(HttpHeaders.PRAGMA, "no-cache")
				.header(HttpHeaders.CONTENT_DISPOSITION, disposition.toString())
				.header("X-Content-Type-Options", "nosniff")
				.body(payload.getBytes(StandardCharsets.UTF_8));
	}

	@PostMapping("/{name}/import")
	public String importConfig(
			@PathVariable("name") String name,
			@RequestParam(name = "file", required = false) MultipartFile file,
			@RequestParam(name = "strategy", defaultValue = "SKIP_EXISTING") String strategyRaw,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(name);
		String selectedStrategy = RealmImportStrategy.UPSERT.name().equalsIgnoreCase(strategyRaw)
				? RealmImportStrategy.UPSERT.name()
				: RealmImportStrategy.SKIP_EXISTING.name();

		if (file == null || file.isEmpty()) {
			return renderImportError(
					realm,
					this.localizer.text("admin.realms.import.error.fileRequired"),
					selectedStrategy,
					authentication,
					csrfToken,
					response,
					model
			);
		}
		if (file.getSize() > RealmConfigCodec.MAX_PAYLOAD_BYTES) {
			return renderImportError(
					realm,
					this.localizer.text("admin.realms.import.error.fileTooLarge"),
					selectedStrategy,
					authentication,
					csrfToken,
					response,
					model
			);
		}

		try {
			RealmExportFormat format = RealmExportFormat.fromFilename(file.getOriginalFilename());
			RealmImportStrategy strategy = RealmImportStrategy.parse(selectedStrategy);
			byte[] bytes = file.getBytes();
			if (bytes.length > RealmConfigCodec.MAX_PAYLOAD_BYTES) {
				return renderImportError(
						realm,
						this.localizer.text("admin.realms.import.error.fileTooLarge"),
						selectedStrategy,
						authentication,
						csrfToken,
						response,
						model
				);
			}
			boolean allowRealmStatusChange = this.layoutSupport.isSuperAdmin(authentication);
			RealmImportSummary summary = this.realmImportService.importConfigForRealm(
					realm.name(), bytes, format, strategy, allowRealmStatusChange);
			this.auditLogService.recordForActor(
					summary.realmId(),
					authentication,
					AuditAction.REALM_IMPORTED,
					"REALM",
					summary.realmId().toString(),
					request,
					"strategy=" + summary.strategy().name()
							+ ",created=" + summary.createdCount()
							+ ",updated=" + summary.updatedCount()
							+ ",skipped=" + summary.skippedCount()
			);
			String statusMessage = this.localizer.text(
					"admin.realms.import.status.completed",
					summary.realmSlug(),
					summary.createdCount(),
					summary.updatedCount(),
					summary.skippedCount()
			);
			redirectAttributes.addFlashAttribute("importStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + summary.realmSlug();
		}
		catch (RealmStatusChangeForbiddenException ex) {
			return renderImportError(
					realm,
					ex.getMessage(),
					selectedStrategy,
					HttpStatus.FORBIDDEN,
					authentication,
					csrfToken,
					response,
					model
			);
		}
		catch (IOException ex) {
			return renderImportError(
					realm,
					this.localizer.text("admin.realms.import.error.readFailed"),
					selectedStrategy,
					authentication,
					csrfToken,
					response,
					model
			);
		}
		catch (RealmConfigException | RealmAlreadyExistsException | IllegalArgumentException | IllegalStateException ex) {
			return renderImportError(
					realm,
					ex.getMessage(),
					selectedStrategy,
					authentication,
					csrfToken,
					response,
					model
			);
		}
	}

	@PostMapping("/{name}")
	public String update(
			@PathVariable("name") String name,
			@RequestParam(name = "displayName", defaultValue = "") String displayName,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(name);
		try {
			Realm updated = this.realmService.update(realm.id(), displayName);
			this.auditLogService.recordForActor(
					updated.id(), authentication, AuditAction.REALM_UPDATED, "REALM", updated.id().toString(), request, updated.name());
			String statusMessage = this.localizer.text("admin.realms.status.updated");
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("realm-settings", updated.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", updated);
				model.addAttribute("displayName", updated.displayName());
				model.addAttribute("editErrorMessage", null);
				model.addAttribute("editStatusMessage", statusMessage);
				return "pages/admin/realms/editForm";
			}
			redirectAttributes.addFlashAttribute("editStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + updated.name();
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.localizer.text("admin.realms.error.displayNameRequired");
			AdminLayoutModel layout = this.layoutSupport.createLayout("realm-settings", realm.name(), authentication, csrfToken);
			populateDetailModel(model, layout, realm, displayName, errorMessage, null, null, null, null, null, null);
			return isHtmxRequest(hxRequest) ? "pages/admin/realms/editForm" : "pages/admin/realms/detail";
		}
	}

	@PostMapping("/{name}/security-policy")
	public String updateSecurityPolicy(
			@PathVariable("name") String name,
			@RequestParam(name = "passwordMinLength", defaultValue = "") String passwordMinLengthRaw,
			@RequestParam(name = "passwordRequireUppercase", defaultValue = "false") boolean passwordRequireUppercase,
			@RequestParam(name = "passwordRequireLowercase", defaultValue = "false") boolean passwordRequireLowercase,
			@RequestParam(name = "passwordRequireDigit", defaultValue = "false") boolean passwordRequireDigit,
			@RequestParam(name = "passwordRequireSpecial", defaultValue = "false") boolean passwordRequireSpecial,
			@RequestParam(name = "passwordHistoryCount", required = false) String passwordHistoryCountRaw,
			@RequestParam(name = "bruteForceEnabled", required = false) Boolean bruteForceEnabledParam,
			@RequestParam(name = "maxLoginFailures", required = false) String maxLoginFailuresRaw,
			@RequestParam(name = "lockoutDurationSeconds", required = false) String lockoutDurationSecondsRaw,
			@RequestParam(name = "mfaRequired", defaultValue = "false") boolean mfaRequired,
			@RequestParam(name = "passkeysEnabled", defaultValue = "false") boolean passkeysEnabled,
			@RequestParam(name = "requireNonVerifiableCallbackConfirmation", defaultValue = "false") boolean requireNonVerifiableCallbackConfirmation,
			@RequestParam(name = "subFormat", required = false) String subFormatRaw,
			@RequestParam(name = "deviceCodeTtlSeconds", required = false) String deviceCodeTtlSecondsRaw,
			@RequestParam(name = "devicePollingIntervalSeconds", required = false) String devicePollingIntervalSecondsRaw,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(name);
		try {
			int passwordMinLength = Integer.parseInt(passwordMinLengthRaw.trim());
			boolean bruteForceEnabled = bruteForceEnabledParam != null
					? bruteForceEnabledParam
					: realm.bruteForceEnabled();
			int maxLoginFailures = (maxLoginFailuresRaw != null && !maxLoginFailuresRaw.isBlank())
					? Integer.parseInt(maxLoginFailuresRaw.trim())
					: realm.maxLoginFailures();
			int lockoutDurationSeconds = (lockoutDurationSecondsRaw != null && !lockoutDurationSecondsRaw.isBlank())
					? Integer.parseInt(lockoutDurationSecondsRaw.trim())
					: realm.lockoutDurationSeconds();
			Realm updated = this.realmService.updateSecurityPolicy(
					realm.id(),
					passwordMinLength,
					passwordRequireUppercase,
					passwordRequireLowercase,
					passwordRequireDigit,
					passwordRequireSpecial,
					bruteForceEnabled,
					maxLoginFailures,
					lockoutDurationSeconds,
					mfaRequired,
					passkeysEnabled,
					requireNonVerifiableCallbackConfirmation
			);
			if (subFormatRaw != null && !subFormatRaw.isBlank()) {
				updated = this.realmService.updateSubFormat(updated.id(), SubFormat.parse(subFormatRaw));
			}
			if (passwordHistoryCountRaw != null && !passwordHistoryCountRaw.isBlank()) {
				int historyCount = Integer.parseInt(passwordHistoryCountRaw.trim());
				updated = this.realmService.updatePasswordHistoryCount(updated.id(), historyCount);
			}
			if ((deviceCodeTtlSecondsRaw != null && !deviceCodeTtlSecondsRaw.isBlank())
					|| (devicePollingIntervalSecondsRaw != null && !devicePollingIntervalSecondsRaw.isBlank())) {
				int deviceCodeTtl = (deviceCodeTtlSecondsRaw != null && !deviceCodeTtlSecondsRaw.isBlank())
						? Integer.parseInt(deviceCodeTtlSecondsRaw.trim())
						: updated.deviceCodeTtlSeconds();
				int devicePollingInterval = (devicePollingIntervalSecondsRaw != null && !devicePollingIntervalSecondsRaw.isBlank())
						? Integer.parseInt(devicePollingIntervalSecondsRaw.trim())
						: updated.devicePollingIntervalSeconds();
				updated = this.realmService.updateDeviceFlowSettings(updated.id(), deviceCodeTtl, devicePollingInterval);
			}
			this.auditLogService.recordForActor(
					updated.id(),
					authentication,
					AuditAction.REALM_UPDATED,
					"REALM",
					updated.id().toString(),
					request,
					"security-policy"
			);
			String statusMessage = this.localizer.text("admin.realms.status.securityPolicyUpdated");
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("realm-settings", updated.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", updated);
				model.addAttribute("policyErrorMessage", null);
				model.addAttribute("policyStatusMessage", statusMessage);
				return "pages/admin/realms/securityPolicyForm";
			}
			redirectAttributes.addFlashAttribute("policyStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + updated.name();
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.localizer.text("admin.realms.error.securityPolicyInvalid");
			AdminLayoutModel layout = this.layoutSupport.createLayout("realm-settings", realm.name(), authentication, csrfToken);
			if (isHtmxRequest(hxRequest)) {
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("policyErrorMessage", errorMessage);
				model.addAttribute("policyStatusMessage", null);
				return "pages/admin/realms/securityPolicyForm";
			}
			populateDetailModel(model, layout, realm, realm.displayName(), null, null, errorMessage, null, null, null, null);
			return "pages/admin/realms/detail";
		}
	}

	@PostMapping("/{name}/self-service")
	public String updateSelfService(
			@PathVariable("name") String name,
			@RequestParam(name = "accessMode", required = false) String accessModeRaw,
			@RequestParam(name = "allowlistEnabled", required = false) Boolean allowlistEnabledParam,
			@RequestParam(name = "registrationEnabled", defaultValue = "false") boolean registrationEnabled,
			@RequestParam(name = "emailVerificationRequired", defaultValue = "false") boolean emailVerificationRequired,
			@RequestParam(name = "passwordResetEnabled", defaultValue = "false") boolean passwordResetEnabled,
			@RequestParam(name = "emailVerificationLinkEnabled", defaultValue = "false") boolean emailVerificationLinkEnabled,
			@RequestParam(name = "emailVerificationCodeEnabled", defaultValue = "false") boolean emailVerificationCodeEnabled,
			@RequestParam(name = "passwordlessEmailOtpEnabled", defaultValue = "false") boolean passwordlessEmailOtpEnabled,
			@RequestParam(name = "passwordlessMagicLinkEnabled", defaultValue = "false") boolean passwordlessMagicLinkEnabled,
			@RequestParam(name = "emailAuthFieldsPresent", defaultValue = "false") boolean emailAuthFieldsPresent,
			@RequestParam(name = "accountLinkingMode", required = false) String accountLinkingModeRaw,
			@RequestParam(name = "allowSelfServiceAccountLinking", defaultValue = "false") boolean allowSelfServiceAccountLinking,
			@RequestParam(name = "accountLinkingFieldsPresent", defaultValue = "false") boolean accountLinkingFieldsPresent,
			@RequestParam(name = "homeRealmDiscoveryEnabled", defaultValue = "false") boolean homeRealmDiscoveryEnabled,
			@RequestParam(name = "homeRealmDiscoveryFieldsPresent", defaultValue = "false") boolean homeRealmDiscoveryFieldsPresent,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(name);
		boolean hasAccessMode = accessModeRaw != null && !accessModeRaw.isBlank();
		AccessMode effectiveAccessMode = hasAccessMode ? AccessMode.parse(accessModeRaw) : null;
		boolean effectiveRegistration = effectiveAccessMode != null
				? effectiveAccessMode == AccessMode.OPEN
				: registrationEnabled;

		boolean effectiveVerifyLink = emailAuthFieldsPresent
				? emailVerificationLinkEnabled
				: realm.emailVerificationLinkEnabled();
		boolean effectiveVerifyCode = emailAuthFieldsPresent
				? emailVerificationCodeEnabled
				: realm.emailVerificationCodeEnabled();
		boolean effectiveOtpEnabled = emailAuthFieldsPresent
				? passwordlessEmailOtpEnabled
				: realm.passwordlessEmailOtpEnabled();
		boolean effectiveMagicEnabled = emailAuthFieldsPresent
				? passwordlessMagicLinkEnabled
				: realm.passwordlessMagicLinkEnabled();

		Realm updated;
		try {
			updated = this.realmService.updateSelfServiceAndEmailAuthSettings(
					realm.id(),
					effectiveRegistration,
					emailVerificationRequired,
					passwordResetEnabled,
					effectiveVerifyLink,
					effectiveVerifyCode,
					effectiveOtpEnabled,
					effectiveMagicEnabled
			);
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.localizer.text("admin.emailAuth.error.verificationMethodRequired");
			AdminLayoutModel layout = this.layoutSupport.createLayout("realm-settings", realm.name(), authentication, csrfToken);
			if (isHtmxRequest(hxRequest)) {
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("emailProviderEnabled", isEmailProviderEnabled(realm));
				model.addAttribute("selfServiceStatusMessage", null);
				model.addAttribute("selfServiceErrorMessage", errorMessage);
				return "pages/admin/realms/selfServiceForm";
			}
			populateDetailModel(model, layout, realm, realm.displayName(), null, null, null, null, null, null, null);
			model.addAttribute("selfServiceErrorMessage", errorMessage);
			return "pages/admin/realms/detail";
		}

		if (effectiveAccessMode != null || allowlistEnabledParam != null) {
			AccessMode targetMode = effectiveAccessMode != null ? effectiveAccessMode : updated.accessMode();
			boolean targetAllowlist = allowlistEnabledParam != null ? allowlistEnabledParam : false;
			updated = this.realmService.updateAccessSettings(updated.id(), targetMode, targetAllowlist);
			this.auditLogService.recordForActor(
					updated.id(),
					authentication,
					AuditAction.ACCESS_MODE_UPDATED,
					"REALM",
					updated.id().toString(),
					request,
					"accessMode=" + targetMode.name() + ",allowlistEnabled=" + targetAllowlist
			);
		}
		if (accountLinkingFieldsPresent || (accountLinkingModeRaw != null && !accountLinkingModeRaw.isBlank())) {
			AccountLinkingMode targetLinkingMode;
			try {
				targetLinkingMode = (accountLinkingModeRaw != null && !accountLinkingModeRaw.isBlank())
						? AccountLinkingMode.parse(accountLinkingModeRaw)
						: updated.accountLinkingMode();
			}
			catch (IllegalArgumentException ex) {
				response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
				String errorMessage = this.localizer.text("admin.accountLinking.error.invalidMode");
				AdminLayoutModel layout = this.layoutSupport.createLayout("realm-settings", realm.name(), authentication, csrfToken);
				if (isHtmxRequest(hxRequest)) {
					model.addAttribute("layout", layout);
					model.addAttribute("realm", updated);
					model.addAttribute("emailProviderEnabled", isEmailProviderEnabled(updated));
					model.addAttribute("selfServiceStatusMessage", null);
					model.addAttribute("selfServiceErrorMessage", errorMessage);
					return "pages/admin/realms/selfServiceForm";
				}
				populateDetailModel(model, layout, updated, updated.displayName(), null, null, null, null, null, null, null);
				model.addAttribute("selfServiceErrorMessage", errorMessage);
				return "pages/admin/realms/detail";
			}
			boolean targetAllowSelfService = accountLinkingFieldsPresent
					? allowSelfServiceAccountLinking
					: updated.allowSelfServiceAccountLinking();
			updated = this.realmService.updateAccountLinkingSettings(
					updated.id(), targetLinkingMode, targetAllowSelfService);
		}
		if (homeRealmDiscoveryFieldsPresent || homeRealmDiscoveryEnabled) {
			updated = this.realmService.updateHomeRealmDiscoveryEnabled(updated.id(), homeRealmDiscoveryEnabled);
		}
		this.auditLogService.recordForActor(
				updated.id(),
				authentication,
				AuditAction.REALM_UPDATED,
				"REALM",
				updated.id().toString(),
				request,
				"self-service"
		);
		String statusMessage = this.localizer.text("admin.realms.status.selfServiceUpdated");
		if (isHtmxRequest(hxRequest)) {
			AdminLayoutModel layout = this.layoutSupport.createLayout("realm-settings", updated.name(), authentication, csrfToken);
			model.addAttribute("layout", layout);
			model.addAttribute("realm", updated);
			model.addAttribute("emailProviderEnabled", isEmailProviderEnabled(updated));
			model.addAttribute("selfServiceStatusMessage", statusMessage);
			model.addAttribute("selfServiceErrorMessage", null);
			return "pages/admin/realms/selfServiceForm";
		}
		redirectAttributes.addFlashAttribute("selfServiceStatusMessage", statusMessage);
		return "redirect:/admin/realms/" + updated.name();
	}

	@PostMapping("/{name}/status")
	public String setEnabled(
			@PathVariable("name") String name,
			@RequestParam("enabled") boolean enabled,
			@RequestParam(name = "view", defaultValue = "detail") String view,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(name);
		try {
			Realm updated = this.realmService.setEnabled(realm.id(), enabled);
			this.auditLogService.recordForActor(
					updated.id(),
					authentication,
					updated.enabled() ? AuditAction.REALM_ENABLED : AuditAction.REALM_DISABLED,
					"REALM",
					updated.id().toString(),
					request,
					updated.name()
			);
			String statusMessage = this.localizer.text(
					updated.enabled() ? "admin.realms.status.enabled" : "admin.realms.status.disabled"
			);
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("realm-settings", updated.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", updated);
				if ("row".equals(view)) {
					return "pages/admin/realms/row";
				}
				model.addAttribute("statusErrorMessage", null);
				model.addAttribute("statusUpdateMessage", statusMessage);
				return "pages/admin/realms/statusSection";
			}
			if ("row".equals(view)) {
				return "redirect:/admin/realms";
			}
			redirectAttributes.addFlashAttribute("statusUpdateMessage", statusMessage);
			return "redirect:/admin/realms/" + updated.name();
		}
		catch (IllegalStateException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.localizer.text("admin.realms.error.masterProtected");
			AdminLayoutModel layout = this.layoutSupport.createLayout("realm-settings", realm.name(), authentication, csrfToken);
			if (isHtmxRequest(hxRequest)) {
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				if ("row".equals(view)) {
					return "pages/admin/realms/row";
				}
				model.addAttribute("statusErrorMessage", errorMessage);
				model.addAttribute("statusUpdateMessage", null);
				return "pages/admin/realms/statusSection";
			}
			populateDetailModel(model, layout, realm, realm.displayName(), null, null, null, null, errorMessage, null, null);
			return "pages/admin/realms/detail";
		}
	}

	@DeleteMapping("/{name}")
	public String delete(
			@PathVariable("name") String name,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		return performDelete(name, hxRequest, authentication, csrfToken, request, response, model);
	}

	@PostMapping("/{name}/delete")
	public String deleteViaPost(
			@PathVariable("name") String name,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		return performDelete(name, hxRequest, authentication, csrfToken, request, response, model);
	}

	private Realm getRealmOrNotFound(String name) {
		return this.realmService.findByName(name)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + name));
	}

	private String performDelete(
			String name,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		Realm realm = getRealmOrNotFound(name);
		try {
			this.realmService.delete(realm.id());
			this.auditLogService.recordForActor(
					null, authentication, AuditAction.REALM_DELETED, "REALM", realm.id().toString(), request, realm.name());
			if (isHtmxRequest(hxRequest)) {
				response.setHeader(HX_REDIRECT_HEADER, "/admin/realms");
				AdminLayoutModel layout = this.layoutSupport.createLayout("realms", null, authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("deleteErrorMessage", null);
				return "pages/admin/realms/dangerSection";
			}
			return "redirect:/admin/realms";
		}
		catch (IllegalStateException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.localizer.text("admin.realms.error.masterProtected");
			return renderDeleteError(realm, errorMessage, hxRequest, authentication, csrfToken, model);
		}
		catch (DataIntegrityViolationException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.localizer.text("admin.realms.error.hasResources");
			return renderDeleteError(realm, errorMessage, hxRequest, authentication, csrfToken, model);
		}
	}

	private String renderDeleteError(
			Realm realm,
			String errorMessage,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("realm-settings", realm.name(), authentication, csrfToken);
		if (isHtmxRequest(hxRequest)) {
			model.addAttribute("layout", layout);
			model.addAttribute("realm", realm);
			model.addAttribute("deleteErrorMessage", errorMessage);
			return "pages/admin/realms/dangerSection";
		}
		populateDetailModel(model, layout, realm, realm.displayName(), null, null, null, null, null, null, errorMessage);
		return "pages/admin/realms/detail";
	}

	private void populateCreateModel(
			Model model,
			Authentication authentication,
			CsrfToken csrfToken,
			String name,
			String displayName,
			String errorMessage
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("realms", null, authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("name", name);
		model.addAttribute("displayName", displayName);
		model.addAttribute("errorMessage", errorMessage);
	}

	private String renderImportError(
			Realm realm,
			String errorMessage,
			String selectedStrategy,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletResponse response,
			Model model
	) {
		return renderImportError(
				realm,
				errorMessage,
				selectedStrategy,
				HttpStatus.UNPROCESSABLE_CONTENT,
				authentication,
				csrfToken,
				response,
				model
		);
	}

	private String renderImportError(
			Realm realm,
			String errorMessage,
			String selectedStrategy,
			HttpStatus status,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletResponse response,
			Model model
	) {
		response.setStatus(status.value());
		AdminLayoutModel layout = this.layoutSupport.createLayout("realm-settings", realm.name(), authentication, csrfToken);
		populateDetailModel(model, layout, realm, realm.displayName(), null, null, null, null, null, null, null);
		model.addAttribute("importErrorMessage", errorMessage);
		model.addAttribute("importStatusMessage", null);
		model.addAttribute("selectedImportStrategy", selectedStrategy);
		return "pages/admin/realms/detail";
	}

	private void populateDetailModel(
			Model model,
			AdminLayoutModel layout,
			Realm realm,
			String displayName,
			String editErrorMessage,
			String editStatusMessage,
			String policyErrorMessage,
			String policyStatusMessage,
			String statusErrorMessage,
			String statusUpdateMessage,
			String deleteErrorMessage
	) {
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("displayName", displayName);
		model.addAttribute("editErrorMessage", editErrorMessage);
		model.addAttribute("editStatusMessage", editStatusMessage);
		model.addAttribute("policyErrorMessage", policyErrorMessage);
		model.addAttribute("policyStatusMessage", policyStatusMessage);
		model.addAttribute("selfServiceStatusMessage", null);
		model.addAttribute("selfServiceErrorMessage", null);
		model.addAttribute("emailProviderEnabled", isEmailProviderEnabled(realm));
		model.addAttribute("statusErrorMessage", statusErrorMessage);
		model.addAttribute("statusUpdateMessage", statusUpdateMessage);
		model.addAttribute("deleteErrorMessage", deleteErrorMessage);
		model.addAttribute("importErrorMessage", null);
		model.addAttribute("importStatusMessage", null);
		model.addAttribute("selectedImportStrategy", RealmImportStrategy.SKIP_EXISTING.name());
	}

	private String resolveCreateValidationError(String trimmedName, String displayName) {
		if (trimmedName.isEmpty()) {
			return this.localizer.text("admin.realms.error.nameRequired");
		}
		if (displayName == null || displayName.isBlank()) {
			return this.localizer.text("admin.realms.error.displayNameRequired");
		}
		return this.localizer.text("admin.realms.error.nameInvalid");
	}

	private boolean isEmailProviderEnabled(Realm realm) {
		return this.realmSmtpService != null && this.realmSmtpService.getOrDefaults(realm.id()).enabled();
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
