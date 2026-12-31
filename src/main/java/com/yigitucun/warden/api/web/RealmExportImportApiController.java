package com.yigitucun.warden.api.web;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

import com.yigitucun.warden.api.security.AdminApiPrincipal;
import com.yigitucun.warden.api.web.dto.RealmIntegrationApiDtos.RealmImportResponse;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.realmconfig.application.RealmConfigCodec;
import com.yigitucun.warden.realmconfig.application.RealmConfigDocument;
import com.yigitucun.warden.realmconfig.application.RealmConfigException;
import com.yigitucun.warden.realmconfig.application.RealmExportFormat;
import com.yigitucun.warden.realmconfig.application.RealmExportService;
import com.yigitucun.warden.realmconfig.application.RealmImportService;
import com.yigitucun.warden.realmconfig.application.RealmImportStrategy;
import com.yigitucun.warden.realmconfig.application.RealmImportSummary;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/realms/{realm}")
public class RealmExportImportApiController {

	private static final String MEDIA_TYPE_YAML = "application/yaml";
	private static final String MEDIA_TYPE_X_YAML = "application/x-yaml";
	private static final String MEDIA_TYPE_TEXT_YAML = "text/yaml";

	private final RealmService realmService;
	private final RealmExportService realmExportService;
	private final RealmImportService realmImportService;
	private final RealmConfigCodec realmConfigCodec;
	private final AdminApiAuditHelper auditHelper;

	public RealmExportImportApiController(
			RealmService realmService,
			RealmExportService realmExportService,
			RealmImportService realmImportService,
			RealmConfigCodec realmConfigCodec,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.realmExportService = realmExportService;
		this.realmImportService = realmImportService;
		this.realmConfigCodec = realmConfigCodec;
		this.auditHelper = auditHelper;
	}

	@GetMapping("/export")
	public ResponseEntity<String> exportRealm(
			@PathVariable("realm") String realmSlug,
			@RequestParam(name = "format", defaultValue = "json") String format,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		RealmExportFormat exportFormat = RealmExportFormat.parse(format);
		String serialized = this.realmExportService.export(realm.id(), exportFormat);

		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.REALM_EXPORTED,
				"REALM",
				realm.id().toString(),
				request,
				"format=" + exportFormat.key()
		);

		ContentDisposition disposition = ContentDisposition.attachment()
				.filename(realm.name() + "-export" + exportFormat.fileExtension(), StandardCharsets.UTF_8)
				.build();

		return ResponseEntity.ok()
				.header(HttpHeaders.CONTENT_TYPE, exportFormat.contentType())
				.header(HttpHeaders.CONTENT_DISPOSITION, disposition.toString())
				.cacheControl(CacheControl.noStore())
				.body(serialized);
	}

	@PostMapping(
			path = "/import",
			consumes = {
					MediaType.APPLICATION_JSON_VALUE,
					MEDIA_TYPE_YAML,
					MEDIA_TYPE_X_YAML,
					MEDIA_TYPE_TEXT_YAML,
					MediaType.TEXT_PLAIN_VALUE
			},
			produces = MediaType.APPLICATION_JSON_VALUE
	)
	public RealmImportResponse importRealm(
			@PathVariable("realm") String realmSlug,
			@RequestParam(name = "strategy", defaultValue = "SKIP_EXISTING") String strategy,
			@RequestParam(name = "format", required = false) String formatParam,
			@RequestHeader(name = HttpHeaders.CONTENT_TYPE, required = false) String contentType,
			@RequestBody byte[] payload,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		RealmImportStrategy importStrategy = RealmImportStrategy.parse(strategy);
		RealmExportFormat format = resolveImportFormat(formatParam, contentType);
		RealmConfigDocument document = this.realmConfigCodec.parse(payload, format);

		if (document.realm() == null || document.realm().slug() == null || document.realm().slug().isBlank()) {
			throw new RealmConfigException("Realm slug is required");
		}
		String documentSlug = document.realm().slug().trim();
		if (!realm.name().equals(documentSlug)) {
			throw new RealmConfigException(
					"Configuration realm slug '" + documentSlug + "' does not match target realm '" + realm.name() + "'");
		}

		boolean allowRealmStatusChange = AdminApiPrincipal.from(authentication)
				.map(AdminApiPrincipal::masterRealm)
				.orElse(false);
		RealmImportSummary summary = this.realmImportService.importDocument(
				document, importStrategy, allowRealmStatusChange);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.REALM_IMPORTED,
				"REALM",
				realm.id().toString(),
				request,
				"strategy=" + importStrategy.name()
						+ ", created=" + summary.createdCount()
						+ ", updated=" + summary.updatedCount()
						+ ", skipped=" + summary.skippedCount()
		);
		return RealmImportResponse.from(summary);
	}

	private static RealmExportFormat resolveImportFormat(String formatParam, String contentType) {
		if (formatParam != null && !formatParam.isBlank()) {
			return RealmExportFormat.parse(formatParam);
		}
		if (contentType != null) {
			String lower = contentType.toLowerCase(Locale.ROOT);
			if (lower.contains("yaml") || lower.contains("yml")) {
				return RealmExportFormat.YAML;
			}
		}
		return RealmExportFormat.JSON;
	}

}
