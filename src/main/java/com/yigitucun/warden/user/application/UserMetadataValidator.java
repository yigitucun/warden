package com.yigitucun.warden.user.application;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeSet;

import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

public final class UserMetadataValidator {

	public static final int MAX_METADATA_BYTES = 16_384;
	public static final int MAX_NESTING_DEPTH = 5;
	private static final int MAX_RAW_INPUT_BYTES = 65_536;
	private static final int PARSER_MAX_NESTING_DEPTH = 16;

	private static final JsonMapper COMPACT_MAPPER = createMapper(false);
	private static final JsonMapper PRETTY_MAPPER = createMapper(true);

	private UserMetadataValidator() {
	}

	private static JsonMapper createMapper(boolean indent) {
		StreamReadConstraints constraints = StreamReadConstraints.builder()
				.maxNestingDepth(PARSER_MAX_NESTING_DEPTH)
				.maxDocumentLength(MAX_RAW_INPUT_BYTES)
				.maxStringLength(MAX_METADATA_BYTES)
				.build();
		JsonFactory factory = JsonFactory.builder()
				.streamReadConstraints(constraints)
				.enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
				.build();
		JsonMapper.Builder builder = JsonMapper.builder(factory);
		if (indent) {
			builder.enable(SerializationFeature.INDENT_OUTPUT);
		}
		return builder.build();
	}

	public static String validateAndNormalize(String rawJson, String fieldName) {
		if (rawJson == null || rawJson.isBlank()) {
			return "{}";
		}
		byte[] rawBytes = rawJson.getBytes(StandardCharsets.UTF_8);
		if (rawBytes.length > MAX_RAW_INPUT_BYTES) {
			throw new UserMetadataValidationException(
					fieldName + " exceeds maximum allowed size of " + MAX_METADATA_BYTES + " bytes");
		}
		JsonNode root;
		try {
			root = COMPACT_MAPPER.readTree(rawJson);
		}
		catch (JacksonException ex) {
			String msg = ex.getMessage() != null && ex.getMessage().toLowerCase().contains("nesting depth")
					? fieldName + " exceeds maximum nesting depth of " + MAX_NESTING_DEPTH
					: fieldName + " must be valid JSON";
			throw new UserMetadataValidationException(msg, ex);
		}
		return validateNode(root, fieldName);
	}

	public static String validateAndNormalizeMap(Map<String, Object> map, String fieldName) {
		if (map == null || map.isEmpty()) {
			return "{}";
		}
		String serialized;
		try {
			serialized = COMPACT_MAPPER.writeValueAsString(map);
		}
		catch (JacksonException ex) {
			throw new UserMetadataValidationException(fieldName + " must be a valid JSON object", ex);
		}
		return validateAndNormalize(serialized, fieldName);
	}

	private static String validateNode(JsonNode root, String fieldName) {
		if (root == null || !root.isObject()) {
			throw new UserMetadataValidationException(fieldName + " must be a JSON object");
		}
		checkDepth(root, 1, fieldName);
		String canonical;
		try {
			canonical = COMPACT_MAPPER.writeValueAsString(root);
		}
		catch (JacksonException ex) {
			throw new UserMetadataValidationException(fieldName + " must be valid JSON", ex);
		}
		byte[] bytes = canonical.getBytes(StandardCharsets.UTF_8);
		if (bytes.length > MAX_METADATA_BYTES) {
			throw new UserMetadataValidationException(
					fieldName + " exceeds maximum allowed size of " + MAX_METADATA_BYTES + " bytes");
		}
		return canonical;
	}

	private static void checkDepth(JsonNode node, int currentDepth, String fieldName) {
		if (currentDepth > MAX_NESTING_DEPTH) {
			throw new UserMetadataValidationException(
					fieldName + " exceeds maximum nesting depth of " + MAX_NESTING_DEPTH);
		}
		if (node.isObject()) {
			for (Map.Entry<String, JsonNode> entry : node.properties()) {
				JsonNode child = entry.getValue();
				if (child != null && (child.isObject() || child.isArray())) {
					checkDepth(child, currentDepth + 1, fieldName);
				}
			}
		}
		else if (node.isArray()) {
			for (JsonNode child : node) {
				if (child != null && (child.isObject() || child.isArray())) {
					checkDepth(child, currentDepth + 1, fieldName);
				}
			}
		}
	}

	public static Map<String, Object> parseObject(String rawJson) {
		if (rawJson == null || rawJson.isBlank()) {
			return Map.of();
		}
		try {
			JsonNode root = COMPACT_MAPPER.readTree(rawJson);
			if (root == null || !root.isObject()) {
				return Map.of();
			}
			Object converted = toJavaValue(root);
			if (converted instanceof Map<?, ?> map) {
				@SuppressWarnings("unchecked")
				Map<String, Object> typed = (Map<String, Object>) map;
				return typed;
			}
			return Map.of();
		}
		catch (JacksonException ex) {
			return Map.of();
		}
	}

	public static String formatPretty(String rawJson) {
		if (rawJson == null || rawJson.isBlank()) {
			return "{}";
		}
		try {
			JsonNode root = COMPACT_MAPPER.readTree(rawJson);
			if (root == null || !root.isObject()) {
				return "{}";
			}
			return PRETTY_MAPPER.writeValueAsString(root);
		}
		catch (JacksonException ex) {
			return "{}";
		}
	}

	public static List<String> diffTopLevelKeys(String beforeJson, String afterJson) {
		JsonNode beforeNode = parseObjectNode(beforeJson);
		JsonNode afterNode = parseObjectNode(afterJson);
		TreeSet<String> allKeys = new TreeSet<>();
		beforeNode.propertyNames().forEach(allKeys::add);
		afterNode.propertyNames().forEach(allKeys::add);
		List<String> changed = new ArrayList<>();
		for (String key : allKeys) {
			JsonNode b = beforeNode.get(key);
			JsonNode a = afterNode.get(key);
			if (!Objects.equals(b, a)) {
				changed.add(key);
			}
		}
		return Collections.unmodifiableList(changed);
	}

	public static Optional<Object> resolveDottedPath(String rawJson, String dottedPath) {
		if (rawJson == null || rawJson.isBlank() || dottedPath == null || dottedPath.isBlank()) {
			return Optional.empty();
		}
		JsonNode current;
		try {
			current = COMPACT_MAPPER.readTree(rawJson);
		}
		catch (JacksonException ex) {
			return Optional.empty();
		}
		if (current == null || !current.isObject()) {
			return Optional.empty();
		}
		String[] segments = dottedPath.split("\\.");
		for (String segment : segments) {
			if (segment.isEmpty() || current == null || !current.isObject()) {
				return Optional.empty();
			}
			current = current.get(segment);
		}
		if (current == null || current.isNull() || current.isMissingNode()) {
			return Optional.empty();
		}
		return Optional.ofNullable(toJavaValue(current));
	}

	private static JsonNode parseObjectNode(String rawJson) {
		if (rawJson == null || rawJson.isBlank()) {
			return COMPACT_MAPPER.createObjectNode();
		}
		try {
			JsonNode node = COMPACT_MAPPER.readTree(rawJson);
			return node != null && node.isObject() ? node : COMPACT_MAPPER.createObjectNode();
		}
		catch (JacksonException ex) {
			return COMPACT_MAPPER.createObjectNode();
		}
	}

	static Object toJavaValue(JsonNode node) {
		if (node == null || node.isNull() || node.isMissingNode()) {
			return null;
		}
		if (node.isObject()) {
			ObjectNode obj = (ObjectNode) node;
			Map<String, Object> map = new LinkedHashMap<>();
			for (Map.Entry<String, JsonNode> entry : obj.properties()) {
				map.put(entry.getKey(), toJavaValue(entry.getValue()));
			}
			return Collections.unmodifiableMap(map);
		}
		if (node.isArray()) {
			ArrayNode arr = (ArrayNode) node;
			List<Object> list = new ArrayList<>(arr.size());
			for (JsonNode child : arr) {
				list.add(toJavaValue(child));
			}
			return Collections.unmodifiableList(list);
		}
		if (node.isBoolean()) {
			return node.booleanValue();
		}
		if (node.isIntegralNumber()) {
			if (node.canConvertToLong()) {
				return node.longValue();
			}
			return node.bigIntegerValue();
		}
		if (node.isFloatingPointNumber()) {
			return node.doubleValue();
		}
		return node.asString();
	}

}
