package com.yigitucun.warden.admin.web;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Locale;

import com.yigitucun.warden.audit.application.AuditLogPage;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.web.WardenLocalizer;
import org.jspecify.annotations.Nullable;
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
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

@Controller
@RequestMapping("/admin/realms/{realm}/audit-logs")
public class AdminAuditLogController {

	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final MediaType CSV_MEDIA_TYPE = MediaType.parseMediaType("text/csv;charset=UTF-8");
	private static final MediaType JSON_MEDIA_TYPE = MediaType.parseMediaType("application/json;charset=UTF-8");
	private static final String CSV_HEADER =
			"id,created_at,action,actor_user_id,actor_username,target_type,target_id,ip_address,user_agent,details";

	private final RealmService realmService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminAuditLogController(
			RealmService realmService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	@GetMapping
	public String list(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "action", defaultValue = "") String actionFilter,
			@RequestParam(name = "actor", defaultValue = "") String actorFilter,
			@RequestParam(name = "from", defaultValue = "") String fromFilter,
			@RequestParam(name = "to", defaultValue = "") String toFilter,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		AdminLayoutModel layout = this.layoutSupport.createLayout("audit-logs", realm.name(), authentication, csrfToken);
		String trimmedAction = actionFilter.trim();
		String trimmedActor = actorFilter.trim();
		String trimmedFrom = fromFilter.trim();
		String trimmedTo = toFilter.trim();
		int safeSize = Math.clamp(size <= 0 ? AuditLogService.DEFAULT_PAGE_SIZE : size, 1, 100);

		AuditLogPage logPage;
		String filterErrorMessage = null;
		try {
			Instant fromInstant = parseFilterTimestamp(trimmedFrom, false);
			Instant toInstant = parseFilterTimestamp(trimmedTo, true);
			if (fromInstant != null && toInstant != null && fromInstant.isAfter(toInstant)) {
				filterErrorMessage = this.localizer.text("admin.audit.filter.error.rangeOrder");
				logPage = new AuditLogPage(List.of(), 0, safeSize, 0, 0);
			}
			else {
				logPage = this.auditLogService.findPageByRealm(
						realm.id(), trimmedAction, trimmedActor, fromInstant, toInstant, page, safeSize);
			}
		}
		catch (DateTimeParseException ex) {
			filterErrorMessage = this.localizer.text("admin.audit.filter.error.invalidTimestamp");
			logPage = new AuditLogPage(List.of(), 0, safeSize, 0, 0);
		}

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("logPage", logPage);
		model.addAttribute("selectedAction", trimmedAction);
		model.addAttribute("selectedActor", trimmedActor);
		model.addAttribute("selectedFrom", trimmedFrom);
		model.addAttribute("selectedTo", trimmedTo);
		model.addAttribute("filterErrorMessage", filterErrorMessage);
		model.addAttribute("filterQuerySuffix", buildFilterQuerySuffix(trimmedAction, trimmedActor, trimmedFrom, trimmedTo));
		model.addAttribute("availableActions", List.of(AuditAction.values()));
		return "pages/admin/audit/list";
	}

	@GetMapping("/export")
	public ResponseEntity<byte[]> export(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "format", defaultValue = "csv") String format,
			@RequestParam(name = "action", defaultValue = "") String actionFilter,
			@RequestParam(name = "actor", defaultValue = "") String actorFilter,
			@RequestParam(name = "from", defaultValue = "") String fromFilter,
			@RequestParam(name = "to", defaultValue = "") String toFilter
	) {
		Realm realm = getRealmOrNotFound(realmName);
		String normalizedFormat = format.trim().toLowerCase(Locale.ROOT);
		if (!"csv".equals(normalizedFormat) && !"json".equals(normalizedFormat)) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unsupported export format: " + format);
		}

		Instant fromInstant;
		Instant toInstant;
		try {
			fromInstant = parseFilterTimestamp(fromFilter.trim(), false);
			toInstant = parseFilterTimestamp(toFilter.trim(), true);
		}
		catch (DateTimeParseException ex) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid timestamp filter", ex);
		}
		if (fromInstant != null && toInstant != null && fromInstant.isAfter(toInstant)) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "'from' timestamp must not be after 'to' timestamp");
		}

		AuditLogService.AuditLogExportBatch batch = this.auditLogService.findForExport(
				realm.id(),
				actionFilter.trim(),
				actorFilter.trim(),
				fromInstant,
				toInstant,
				AuditLogService.DEFAULT_EXPORT_MAX_ROWS
		);

		String body;
		MediaType contentType;
		String extension;
		if ("csv".equals(normalizedFormat)) {
			body = toCsv(batch.items());
			contentType = CSV_MEDIA_TYPE;
			extension = ".csv";
		}
		else {
			body = toJson(realm.name(), batch);
			contentType = JSON_MEDIA_TYPE;
			extension = ".json";
		}

		ContentDisposition disposition = ContentDisposition.attachment()
				.filename(realm.name() + "-audit-logs" + extension, StandardCharsets.UTF_8)
				.build();

		ResponseEntity.BodyBuilder response = ResponseEntity.ok()
				.contentType(contentType)
				.cacheControl(CacheControl.noStore())
				.header(HttpHeaders.PRAGMA, "no-cache")
				.header(HttpHeaders.CONTENT_DISPOSITION, disposition.toString())
				.header("X-Content-Type-Options", "nosniff");
		if (batch.truncated()) {
			response.header("X-Warden-Truncated", "true");
		}
		return response.body(body.getBytes(StandardCharsets.UTF_8));
	}

	public static String badgeVariant(String action) {
		if (action == null) {
			return "outline";
		}
		if (action.endsWith("_DELETED")
				|| action.equals(AuditAction.LOGIN_FAILURE.name())
				|| action.equals(AuditAction.JWK_REVOKED.name())
				|| action.equals(AuditAction.DELEGATED_ADMIN_REVOKED.name())
				|| action.equals(AuditAction.REFRESH_TOKEN_REUSE_DETECTED.name())
				|| action.equals(AuditAction.RATE_LIMIT_EXCEEDED.name())
				|| action.equals(AuditAction.DEVICE_AUTHORIZATION_DENIED.name())) {
			return "destructive";
		}
		if (action.equals(AuditAction.DELEGATED_ADMIN_UPDATED.name())
				|| action.equals(AuditAction.FEDERATED_IDENTITY_UNLINKED.name())
				|| action.equals(AuditAction.USERS_BULK_IMPORTED.name())
				|| action.contains("ROTATED")
				|| action.contains("RESET")
				|| action.contains("REVOKED")
				|| action.endsWith("_REMOVED")
				|| action.endsWith("_DISABLED")) {
			return "secondary";
		}
		return "outline";
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	static @Nullable Instant parseFilterTimestamp(String raw, boolean endOfDay) {
		if (raw == null || raw.isBlank()) {
			return null;
		}
		String trimmed = raw.trim();
		try {
			return Instant.parse(trimmed);
		}
		catch (DateTimeParseException ignored) {
		}
		try {
			return LocalDateTime.parse(trimmed).toInstant(ZoneOffset.UTC);
		}
		catch (DateTimeParseException ignored) {
		}
		LocalDate date = LocalDate.parse(trimmed);
		if (endOfDay) {
			return date.atTime(LocalTime.MAX).toInstant(ZoneOffset.UTC).truncatedTo(ChronoUnit.MICROS);
		}
		return date.atStartOfDay(ZoneOffset.UTC).toInstant();
	}

	private static String buildFilterQuerySuffix(String action, String actor, String from, String to) {
		StringBuilder suffix = new StringBuilder();
		appendQueryParam(suffix, "action", action);
		appendQueryParam(suffix, "actor", actor);
		appendQueryParam(suffix, "from", from);
		appendQueryParam(suffix, "to", to);
		return suffix.toString();
	}

	private static void appendQueryParam(StringBuilder sb, String name, String value) {
		if (value != null && !value.isEmpty()) {
			sb.append('&')
					.append(name)
					.append('=')
					.append(URLEncoder.encode(value, StandardCharsets.UTF_8));
		}
	}

	private static String toCsv(List<AuditLog> items) {
		StringBuilder sb = new StringBuilder(CSV_HEADER).append("\r\n");
		for (AuditLog entry : items) {
			sb.append(csvCell(entry.id() != null ? entry.id().toString() : null)).append(',')
					.append(csvCell(entry.createdAt() != null ? entry.createdAt().toString() : null)).append(',')
					.append(csvCell(entry.action())).append(',')
					.append(csvCell(entry.actorUserId() != null ? entry.actorUserId().toString() : null)).append(',')
					.append(csvCell(entry.actorUsername())).append(',')
					.append(csvCell(entry.targetType())).append(',')
					.append(csvCell(entry.targetId())).append(',')
					.append(csvCell(entry.ipAddress())).append(',')
					.append(csvCell(entry.userAgent())).append(',')
					.append(csvCell(entry.details()))
					.append("\r\n");
		}
		return sb.toString();
	}

	static String csvCell(@Nullable String value) {
		if (value == null || value.isEmpty()) {
			return "";
		}
		String sanitized = needsFormulaNeutralization(value) ? "'" + value : value;
		if (sanitized.indexOf(',') >= 0
				|| sanitized.indexOf('"') >= 0
				|| sanitized.indexOf('\r') >= 0
				|| sanitized.indexOf('\n') >= 0) {
			return '"' + sanitized.replace("\"", "\"\"") + '"';
		}
		return sanitized;
	}

	private static boolean needsFormulaNeutralization(String value) {
		if (value.isEmpty()) {
			return false;
		}
		char first = value.charAt(0);
		if (first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r') {
			return true;
		}
		int idx = 0;
		while (idx < value.length() && Character.isWhitespace(value.charAt(idx))) {
			idx++;
		}
		if (idx < value.length()) {
			char firstNonWhitespace = value.charAt(idx);
			return firstNonWhitespace == '='
					|| firstNonWhitespace == '+'
					|| firstNonWhitespace == '-'
					|| firstNonWhitespace == '@';
		}
		return false;
	}

	private static String toJson(String realmName, AuditLogService.AuditLogExportBatch batch) {
		ObjectNode root = JSON_MAPPER.createObjectNode();
		root.put("realm", realmName);
		root.put("exportedAt", Instant.now().toString());
		root.put("truncated", batch.truncated());
		root.put("count", batch.items().size());
		ArrayNode itemsNode = root.putArray("items");
		for (AuditLog entry : batch.items()) {
			ObjectNode item = itemsNode.addObject();
			putNullable(item, "id", entry.id() != null ? entry.id().toString() : null);
			putNullable(item, "actorUserId", entry.actorUserId() != null ? entry.actorUserId().toString() : null);
			putNullable(item, "actorUsername", entry.actorUsername());
			putNullable(item, "action", entry.action());
			putNullable(item, "targetType", entry.targetType());
			putNullable(item, "targetId", entry.targetId());
			putNullable(item, "ipAddress", entry.ipAddress());
			putNullable(item, "userAgent", entry.userAgent());
			putNullable(item, "details", entry.details());
			putNullable(item, "createdAt", entry.createdAt() != null ? entry.createdAt().toString() : null);
		}
		return JSON_MAPPER.writeValueAsString(root);
	}

	private static void putNullable(ObjectNode node, String field, @Nullable String value) {
		if (value != null) {
			node.put(field, value);
		}
		else {
			node.putNull(field);
		}
	}

}
