package com.yigitucun.warden.admin.web;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.userimport.application.BulkImportConflictMode;
import com.yigitucun.warden.userimport.application.BulkImportFormat;
import com.yigitucun.warden.userimport.application.BulkUserImportParser;
import com.yigitucun.warden.userimport.application.BulkUserImportPayloadTooLargeException;
import com.yigitucun.warden.userimport.application.BulkUserImportResult;
import com.yigitucun.warden.userimport.application.BulkUserImportService;
import com.yigitucun.warden.userimport.application.BulkUserImportValidationException;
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
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

@Controller
@RequestMapping("/admin/realms/{realm}/users/import")
class AdminUserImportController {

	private final BulkUserImportService bulkUserImportService;
	private final AuditLogService auditLogService;
	private final AdminUserViewSupport support;
	private final WardenLocalizer localizer;

	AdminUserImportController(
			BulkUserImportService bulkUserImportService,
			AuditLogService auditLogService,
			AdminUserViewSupport support,
			WardenLocalizer localizer
	) {
		this.bulkUserImportService = bulkUserImportService;
		this.auditLogService = auditLogService;
		this.support = support;
		this.localizer = localizer;
	}

	@GetMapping
	public String showImportPage(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
		if (layout.readOnly()) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Read-only realm viewers cannot import users");
		}
		populateModel(model, layout, realm, BulkImportFormat.JSON, BulkImportConflictMode.SKIP, null, null);
		return "pages/admin/users/import";
	}

	@PostMapping
	public String handleImport(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "format", defaultValue = "JSON") String formatParam,
			@RequestParam(name = "conflictMode", defaultValue = "SKIP") String conflictModeParam,
			@RequestParam(name = "dryRun", defaultValue = "true") boolean dryRun,
			@RequestParam(name = "file", required = false) MultipartFile file,
			@RequestParam(name = "payload", required = false) String payload,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
		if (layout.readOnly()) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Read-only realm viewers cannot import users");
		}

		BulkImportFormat selectedFormat = BulkImportFormat.JSON;
		BulkImportConflictMode selectedMode = BulkImportConflictMode.SKIP;
		try {
			selectedFormat = BulkImportFormat.parse(formatParam);
			selectedMode = BulkImportConflictMode.parse(conflictModeParam);

			byte[] payloadBytes = resolvePayloadBytes(file, payload);
			BulkUserImportResult result = this.bulkUserImportService.importUsers(
					realm.id(), selectedFormat, payloadBytes, selectedMode, dryRun);

			if (result.hasChanges()) {
				this.auditLogService.recordForActor(
						realm.id(),
						authentication,
						AuditAction.USERS_BULK_IMPORTED,
						"USER",
						realm.name(),
						request,
						result.auditDetails()
				);
			}

			if (!dryRun && selectedMode == BulkImportConflictMode.FAIL && result.failed() > 0) {
				response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			}
			populateModel(model, layout, realm, selectedFormat, selectedMode, result, null);
			return "pages/admin/users/import";
		}
		catch (BulkUserImportPayloadTooLargeException ex) {
			response.setStatus(HttpStatus.CONTENT_TOO_LARGE.value());
			populateModel(model, layout, realm, selectedFormat, selectedMode, null,
					this.localizer.text("admin.users.import.error.tooLarge"));
			return "pages/admin/users/import";
		}
		catch (BulkUserImportValidationException | IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateModel(model, layout, realm, selectedFormat, selectedMode, null, ex.getMessage());
			return "pages/admin/users/import";
		}
		catch (IOException ex) {
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			populateModel(model, layout, realm, selectedFormat, selectedMode, null,
					this.localizer.text("admin.users.import.error.readFailed"));
			return "pages/admin/users/import";
		}
	}

	private byte[] resolvePayloadBytes(MultipartFile file, String payload) throws IOException {
		if (file != null && !file.isEmpty()) {
			if (file.getSize() > BulkUserImportParser.MAX_PAYLOAD_BYTES) {
				throw new BulkUserImportPayloadTooLargeException(
						"Import payload exceeds maximum allowed size of 5 MB");
			}
			return file.getBytes();
		}
		if (payload == null || payload.isBlank()) {
			throw new BulkUserImportValidationException(this.localizer.text("admin.users.import.error.emptyPayload"));
		}
		byte[] bytes = payload.getBytes(StandardCharsets.UTF_8);
		if (bytes.length > BulkUserImportParser.MAX_PAYLOAD_BYTES) {
			throw new BulkUserImportPayloadTooLargeException(
					"Import payload exceeds maximum allowed size of 5 MB");
		}
		return bytes;
	}

	private static void populateModel(
			Model model,
			AdminLayoutModel layout,
			Realm realm,
			BulkImportFormat format,
			BulkImportConflictMode conflictMode,
			BulkUserImportResult result,
			String errorMessage
	) {
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("selectedFormat", format.name());
		model.addAttribute("selectedConflictMode", conflictMode.name());
		model.addAttribute("importResult", result);
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("availableFormats", List.of(BulkImportFormat.values()));
		model.addAttribute("availableConflictModes", List.of(BulkImportConflictMode.values()));
	}

}
