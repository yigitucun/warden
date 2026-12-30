package com.yigitucun.warden.userimport.application;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.jspecify.annotations.Nullable;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Strict, bounded parser for bulk user import payloads in JSON and RFC 4180 CSV formats.
 *
 * <p>Enforces maximum payload size ({@value #MAX_PAYLOAD_BYTES} bytes) and maximum row count
 * ({@value #MAX_ROWS} rows). Never logs or echoes sensitive field values.
 */
public final class BulkUserImportParser {

	public static final int MAX_PAYLOAD_BYTES = 5 * 1024 * 1024;
	public static final int MAX_ROWS = 1_000;
	private static final int MAX_JSON_NESTING_DEPTH = 16;

	private static final JsonMapper JSON_MAPPER = createJsonMapper();

	private BulkUserImportParser() {
	}

	private static JsonMapper createJsonMapper() {
		StreamReadConstraints constraints = StreamReadConstraints.builder()
				.maxNestingDepth(MAX_JSON_NESTING_DEPTH)
				.maxDocumentLength(MAX_PAYLOAD_BYTES + 1_024)
				.maxStringLength(MAX_PAYLOAD_BYTES)
				.build();
		JsonFactory factory = JsonFactory.builder()
				.streamReadConstraints(constraints)
				.enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
				.build();
		return JsonMapper.builder(factory).build();
	}

	public static List<BulkUserImportRow> parse(BulkImportFormat format, byte[] rawBytes) {
		if (rawBytes == null || rawBytes.length == 0) {
			throw new BulkUserImportValidationException("Import payload must not be empty");
		}
		if (rawBytes.length > MAX_PAYLOAD_BYTES) {
			throw new BulkUserImportPayloadTooLargeException(
					"Import payload exceeds maximum allowed size of 5 MB");
		}
		String content = stripBom(new String(rawBytes, StandardCharsets.UTF_8));
		if (content.isBlank()) {
			throw new BulkUserImportValidationException("Import payload must not be empty");
		}
		return switch (format) {
			case JSON -> parseJson(content);
			case CSV -> parseCsv(content);
		};
	}

	public static List<BulkUserImportRow> parse(BulkImportFormat format, String content) {
		if (content == null || content.isBlank()) {
			throw new BulkUserImportValidationException("Import payload must not be empty");
		}
		return parse(format, content.getBytes(StandardCharsets.UTF_8));
	}

	private static List<BulkUserImportRow> parseJson(String content) {
		JsonNode root;
		try {
			root = JSON_MAPPER.readTree(content);
		}
		catch (JacksonException ex) {
			throw new BulkUserImportValidationException("Malformed JSON import payload", ex);
		}

		JsonNode usersNode;
		if (root != null && root.isArray()) {
			usersNode = root;
		}
		else if (root != null && root.isObject() && root.has("users")) {
			usersNode = root.get("users");
			if (usersNode == null || !usersNode.isArray()) {
				throw new BulkUserImportValidationException("JSON field 'users' must be an array");
			}
		}
		else {
			throw new BulkUserImportValidationException(
					"JSON import payload must be an array of user objects or an object containing a 'users' array");
		}

		if (usersNode.size() > MAX_ROWS) {
			throw new BulkUserImportValidationException(
					"Import payload exceeds maximum limit of " + MAX_ROWS + " users per request");
		}

		List<BulkUserImportRow> rows = new ArrayList<>(usersNode.size());
		for (int i = 0; i < usersNode.size(); i++) {
			int rowNumber = i + 1;
			JsonNode item = usersNode.get(i);
			if (item == null || !item.isObject()) {
				rows.add(errorRow(rowNumber, null, "row", "Each user entry must be a JSON object"));
				continue;
			}
			rows.add(parseJsonRow(rowNumber, item));
		}
		return rows;
	}

	private static BulkUserImportRow parseJsonRow(int rowNumber, JsonNode node) {
		String username = readNullableString(node, "username");
		if (hasNonStringNonNull(node, "username")) {
			return errorRow(rowNumber, null, "username", "username must be a string");
		}
		if (hasNonStringNonNull(node, "email")) {
			return errorRow(rowNumber, username, "email", "email must be a string");
		}
		String email = readNullableString(node, "email");
		String firstName = readOptionalTextField(node, "firstName", "first_name");
		if (isInvalidOptionalString(node, "firstName", "first_name")) {
			return errorRow(rowNumber, username, "firstName", "firstName must be a string");
		}
		String lastName = readOptionalTextField(node, "lastName", "last_name");
		if (isInvalidOptionalString(node, "lastName", "last_name")) {
			return errorRow(rowNumber, username, "lastName", "lastName must be a string");
		}

		Boolean emailVerified;
		try {
			emailVerified = readOptionalBoolean(node, "emailVerified", "email_verified");
		}
		catch (IllegalArgumentException ex) {
			return errorRow(rowNumber, username, "emailVerified", "emailVerified must be a boolean");
		}

		Boolean enabled;
		try {
			enabled = readOptionalBoolean(node, "enabled", "enabled");
		}
		catch (IllegalArgumentException ex) {
			return errorRow(rowNumber, username, "enabled", "enabled must be a boolean");
		}

		String passwordHash;
		JsonNode hashNode = firstPresentNode(node, "passwordHash", "password_hash");
		if (hashNode == null || hashNode.isNull()) {
			passwordHash = null;
		}
		else if (hashNode.isString()) {
			String text = hashNode.asString();
			passwordHash = text.isBlank() ? null : text;
		}
		else {
			return errorRow(rowNumber, username, "passwordHash", "passwordHash must be a string or null");
		}

		List<String> roles;
		try {
			roles = readOptionalStringList(node, "roles");
		}
		catch (IllegalArgumentException ex) {
			return errorRow(rowNumber, username, "roles", ex.getMessage());
		}

		List<String> groups;
		try {
			groups = readOptionalStringList(node, "groups");
		}
		catch (IllegalArgumentException ex) {
			return errorRow(rowNumber, username, "groups", ex.getMessage());
		}

		String publicMetadata;
		try {
			publicMetadata = readOptionalMetadata(node, "publicMetadata", "public_metadata");
		}
		catch (IllegalArgumentException ex) {
			return errorRow(rowNumber, username, "publicMetadata", ex.getMessage());
		}

		String privateMetadata;
		try {
			privateMetadata = readOptionalMetadata(node, "privateMetadata", "private_metadata");
		}
		catch (IllegalArgumentException ex) {
			return errorRow(rowNumber, username, "privateMetadata", ex.getMessage());
		}

		return new BulkUserImportRow(
				rowNumber,
				username,
				email,
				emailVerified,
				firstName,
				lastName,
				enabled,
				passwordHash,
				roles,
				groups,
				publicMetadata,
				privateMetadata,
				null,
				null
		);
	}

	private static List<BulkUserImportRow> parseCsv(String content) {
		List<List<String>> records = parseRfc4180Csv(content);
		if (records.isEmpty()) {
			throw new BulkUserImportValidationException("CSV import payload must contain a header row");
		}
		List<String> rawHeaders = records.getFirst();
		Map<String, Integer> headerIndex = new LinkedHashMap<>();
		for (int i = 0; i < rawHeaders.size(); i++) {
			String key = normalizeHeader(rawHeaders.get(i));
			if (!key.isEmpty()) {
				headerIndex.putIfAbsent(key, i);
			}
		}
		if (!headerIndex.containsKey("username")) {
			throw new BulkUserImportValidationException("CSV header must include a 'username' column");
		}

		int dataRowCount = records.size() - 1;
		if (dataRowCount > MAX_ROWS) {
			throw new BulkUserImportValidationException(
					"Import payload exceeds maximum limit of " + MAX_ROWS + " users per request");
		}

		List<BulkUserImportRow> rows = new ArrayList<>(dataRowCount);
		for (int i = 1; i < records.size(); i++) {
			int rowNumber = i;
			List<String> cols = records.get(i);
			rows.add(parseCsvRow(rowNumber, headerIndex, cols));
		}
		return rows;
	}

	private static BulkUserImportRow parseCsvRow(
			int rowNumber,
			Map<String, Integer> headers,
			List<String> cols
	) {
		String username = readCsvColumn(headers, cols, "username");
		String email = blankToNull(readCsvColumn(headers, cols, "email"));
		String firstName = blankToNull(readCsvColumn(headers, cols, "firstname"));
		String lastName = blankToNull(readCsvColumn(headers, cols, "lastname"));
		String rawPasswordHash = readCsvColumn(headers, cols, "passwordhash");
		String passwordHash = (rawPasswordHash == null || rawPasswordHash.isBlank()) ? null : rawPasswordHash;

		Boolean emailVerified;
		try {
			emailVerified = parseOptionalBooleanString(readCsvColumn(headers, cols, "emailverified"), "emailVerified");
		}
		catch (IllegalArgumentException ex) {
			return errorRow(rowNumber, username, "emailVerified", ex.getMessage());
		}

		Boolean enabled;
		try {
			enabled = parseOptionalBooleanString(readCsvColumn(headers, cols, "enabled"), "enabled");
		}
		catch (IllegalArgumentException ex) {
			return errorRow(rowNumber, username, "enabled", ex.getMessage());
		}

		List<String> roles = headers.containsKey("roles")
				? splitDelimitedList(readCsvColumn(headers, cols, "roles"))
				: null;
		List<String> groups = headers.containsKey("groups")
				? splitDelimitedList(readCsvColumn(headers, cols, "groups"))
				: null;

		String publicMetadata = headers.containsKey("publicmetadata")
				? blankToNull(readCsvColumn(headers, cols, "publicmetadata"))
				: null;
		String privateMetadata = headers.containsKey("privatemetadata")
				? blankToNull(readCsvColumn(headers, cols, "privatemetadata"))
				: null;

		return new BulkUserImportRow(
				rowNumber,
				username,
				email,
				emailVerified,
				firstName,
				lastName,
				enabled,
				passwordHash,
				roles,
				groups,
				publicMetadata,
				privateMetadata,
				null,
				null
		);
	}

	/**
	 * Strict RFC 4180 CSV parser supporting quoted fields, escaped double-quotes ({@code ""}),
	 * embedded commas/newlines inside quotes, and CRLF/LF/CR line endings.
	 * Rejects unclosed quotes and garbage after closing quotes; caps data rows at {@value #MAX_ROWS}.
	 */
	static List<List<String>> parseRfc4180Csv(String input) {
		List<List<String>> records = new ArrayList<>();
		List<String> currentRow = new ArrayList<>();
		StringBuilder field = new StringBuilder();
		boolean inQuotes = false;
		boolean afterClosingQuote = false;
		boolean fieldStarted = false;
		int len = input.length();
		int i = 0;

		while (i < len) {
			char ch = input.charAt(i);
			if (inQuotes) {
				if (ch == '"') {
					if (i + 1 < len && input.charAt(i + 1) == '"') {
						field.append('"');
						i += 2;
					}
					else {
						inQuotes = false;
						afterClosingQuote = true;
						i++;
					}
				}
				else {
					field.append(ch);
					i++;
				}
			}
			else if (afterClosingQuote) {
				if (ch == ',') {
					currentRow.add(field.toString());
					field.setLength(0);
					afterClosingQuote = false;
					fieldStarted = true;
					i++;
				}
				else if (ch == '\r' || ch == '\n') {
					currentRow.add(field.toString());
					field.setLength(0);
					addNonEmptyCsvRecord(records, currentRow);
					currentRow = new ArrayList<>();
					afterClosingQuote = false;
					fieldStarted = false;
					if (ch == '\r' && i + 1 < len && input.charAt(i + 1) == '\n') {
						i += 2;
					}
					else {
						i++;
					}
				}
				else {
					throw new BulkUserImportValidationException(
							"Malformed CSV: unexpected character after closing quote on row " + (records.size() + 1));
				}
			}
			else {
				if (ch == '"') {
					if (field.length() > 0) {
						throw new BulkUserImportValidationException(
								"Malformed CSV: unexpected quote inside unquoted field on row " + (records.size() + 1));
					}
					inQuotes = true;
					fieldStarted = true;
					i++;
				}
				else if (ch == ',') {
					currentRow.add(field.toString());
					field.setLength(0);
					fieldStarted = true;
					i++;
				}
				else if (ch == '\r' || ch == '\n') {
					if (fieldStarted || field.length() > 0 || !currentRow.isEmpty()) {
						currentRow.add(field.toString());
						field.setLength(0);
						addNonEmptyCsvRecord(records, currentRow);
						currentRow = new ArrayList<>();
						fieldStarted = false;
					}
					if (ch == '\r' && i + 1 < len && input.charAt(i + 1) == '\n') {
						i += 2;
					}
					else {
						i++;
					}
				}
				else {
					field.append(ch);
					fieldStarted = true;
					i++;
				}
			}
		}

		if (inQuotes) {
			throw new BulkUserImportValidationException("Malformed CSV: unclosed quoted field");
		}
		if (fieldStarted || afterClosingQuote || field.length() > 0 || !currentRow.isEmpty()) {
			currentRow.add(field.toString());
			addNonEmptyCsvRecord(records, currentRow);
		}
		return records;
	}

	private static void addNonEmptyCsvRecord(List<List<String>> records, List<String> row) {
		if (row.size() == 1 && row.getFirst().isBlank() && !records.isEmpty()) {
			return;
		}
		if (records.size() >= MAX_ROWS + 1) {
			throw new BulkUserImportValidationException(
					"Import payload exceeds maximum limit of " + MAX_ROWS + " users per request");
		}
		records.add(row);
	}

	private static String normalizeHeader(String raw) {
		if (raw == null) {
			return "";
		}
		return raw.trim().toLowerCase(Locale.ROOT).replace("_", "").replace("-", "");
	}

	private static @Nullable String readCsvColumn(
			Map<String, Integer> headers,
			List<String> cols,
			String normalizedKey
	) {
		Integer idx = headers.get(normalizedKey);
		if (idx == null || idx >= cols.size()) {
			return null;
		}
		return cols.get(idx);
	}

	private static List<String> splitDelimitedList(@Nullable String raw) {
		if (raw == null || raw.isBlank()) {
			return List.of();
		}
		String[] parts = raw.split("[;|]");
		LinkedHashSet<String> unique = new LinkedHashSet<>();
		for (String part : parts) {
			String trimmed = part.trim();
			if (!trimmed.isEmpty()) {
				unique.add(trimmed);
			}
		}
		return List.copyOf(unique);
	}

	private static @Nullable Boolean parseOptionalBooleanString(@Nullable String raw, String field) {
		if (raw == null || raw.isBlank()) {
			return null;
		}
		return switch (raw.trim().toLowerCase(Locale.ROOT)) {
			case "true", "1", "yes" -> Boolean.TRUE;
			case "false", "0", "no" -> Boolean.FALSE;
			default -> throw new IllegalArgumentException(field + " must be true or false");
		};
	}

	private static @Nullable String readNullableString(JsonNode node, String field) {
		JsonNode child = node.get(field);
		if (child == null || child.isNull() || !child.isString()) {
			return null;
		}
		return child.asString();
	}

	private static boolean hasNonStringNonNull(JsonNode node, String field) {
		JsonNode child = node.get(field);
		return child != null && !child.isNull() && !child.isString();
	}

	private static @Nullable JsonNode firstPresentNode(JsonNode node, String primary, String fallback) {
		if (node.has(primary)) {
			return node.get(primary);
		}
		if (node.has(fallback)) {
			return node.get(fallback);
		}
		return null;
	}

	private static @Nullable String readOptionalTextField(JsonNode node, String primary, String fallback) {
		JsonNode child = firstPresentNode(node, primary, fallback);
		if (child == null || child.isNull() || !child.isString()) {
			return null;
		}
		return blankToNull(child.asString());
	}

	private static boolean isInvalidOptionalString(JsonNode node, String primary, String fallback) {
		JsonNode child = firstPresentNode(node, primary, fallback);
		return child != null && !child.isNull() && !child.isString();
	}

	private static @Nullable Boolean readOptionalBoolean(JsonNode node, String primary, String fallback) {
		JsonNode child = firstPresentNode(node, primary, fallback);
		if (child == null || child.isNull()) {
			return null;
		}
		if (child.isBoolean()) {
			return child.booleanValue();
		}
		throw new IllegalArgumentException("Expected boolean");
	}

	private static @Nullable List<String> readOptionalStringList(JsonNode node, String field) {
		if (!node.has(field) || node.get(field).isNull()) {
			return null;
		}
		JsonNode child = node.get(field);
		if (!child.isArray()) {
			throw new IllegalArgumentException(field + " must be an array of strings");
		}
		LinkedHashSet<String> unique = new LinkedHashSet<>();
		for (JsonNode elem : child) {
			if (elem == null || !elem.isString()) {
				throw new IllegalArgumentException(field + " must contain only strings");
			}
			String trimmed = elem.asString().trim();
			if (!trimmed.isEmpty()) {
				unique.add(trimmed);
			}
		}
		return List.copyOf(unique);
	}

	private static @Nullable String readOptionalMetadata(JsonNode node, String primary, String fallback) {
		JsonNode child = firstPresentNode(node, primary, fallback);
		if (child == null || child.isNull()) {
			return null;
		}
		if (child.isObject()) {
			try {
				return JSON_MAPPER.writeValueAsString(child);
			}
			catch (JacksonException ex) {
				throw new IllegalArgumentException(primary + " must be a valid JSON object", ex);
			}
		}
		if (child.isString()) {
			String text = child.asString();
			return text.isBlank() ? "{}" : text;
		}
		throw new IllegalArgumentException(primary + " must be a JSON object");
	}

	private static BulkUserImportRow errorRow(
			int rowNumber,
			@Nullable String identifier,
			String field,
			String message
	) {
		return new BulkUserImportRow(
				rowNumber, identifier, null, null, null, null, null, null, null, null, null, null, field, message);
	}

	private static @Nullable String blankToNull(@Nullable String value) {
		if (value == null || value.isBlank()) {
			return null;
		}
		return value.trim();
	}

	private static String stripBom(String content) {
		return (!content.isEmpty() && content.charAt(0) == '\uFEFF')
				? content.substring(1)
				: content;
	}

}
