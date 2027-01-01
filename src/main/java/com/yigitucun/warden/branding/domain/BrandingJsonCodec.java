package com.yigitucun.warden.branding.domain;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.annotation.JsonInclude;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Jackson 3 JSONB serializer/deserializer for {@link BrandingThemeConfig} and
 * {@link BrandingTextOverrides}.
 */
public final class BrandingJsonCodec {

	public static final String EMPTY_OBJECT_JSON = "{}";
	public static final int MAX_THEME_JSON_BYTES = 32_768;

	private static final Logger log = LoggerFactory.getLogger(BrandingJsonCodec.class);
	private static final JsonMapper MAPPER = buildMapper();

	private BrandingJsonCodec() {
	}

	private static JsonMapper buildMapper() {
		StreamReadConstraints constraints = StreamReadConstraints.builder()
				.maxNestingDepth(16)
				.maxStringLength(8_192)
				.maxDocumentLength(BrandingTextOverrides.MAX_JSON_BYTES * 2)
				.build();
		JsonFactory factory = JsonFactory.builder()
				.streamReadConstraints(constraints)
				.build();
		return JsonMapper.builder(factory)
				.disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
				.changeDefaultPropertyInclusion(incl -> incl.withValueInclusion(JsonInclude.Include.NON_NULL))
				.build();
	}

	public static String themeConfigToJson(@Nullable BrandingThemeConfig config) {
		if (config == null || config.isEmpty()) {
			return EMPTY_OBJECT_JSON;
		}
		try {
			String json = MAPPER.writeValueAsString(config);
			if (json.getBytes(StandardCharsets.UTF_8).length > MAX_THEME_JSON_BYTES) {
				throw new IllegalArgumentException(
						"Theme configuration exceeds maximum size of " + MAX_THEME_JSON_BYTES + " bytes");
			}
			return json;
		}
		catch (JacksonException ex) {
			throw new IllegalStateException("Failed to serialize branding theme config", ex);
		}
	}

	public static BrandingThemeConfig themeConfigFromJson(@Nullable String rawJson) {
		if (rawJson == null || rawJson.isBlank() || EMPTY_OBJECT_JSON.equals(rawJson.trim())) {
			return BrandingThemeConfig.empty();
		}
		try {
			BrandingThemeConfig parsed = MAPPER.readValue(rawJson, BrandingThemeConfig.class);
			return parsed == null || parsed.isEmpty() ? BrandingThemeConfig.empty() : parsed;
		}
		catch (JacksonException ex) {
			log.warn("Failed to deserialize branding theme_config JSON; falling back to empty theme: {}", ex.getMessage());
			return BrandingThemeConfig.empty();
		}
	}

	/**
	 * Strictly parses a user-supplied JSON payload into a {@link BrandingThemeConfig},
	 * rejecting blank, oversized, malformed, or type-invalid JSON with an
	 * {@link IllegalArgumentException}.
	 */
	public static BrandingThemeConfig parseStrictThemeConfig(@Nullable String rawJson) {
		if (rawJson == null || rawJson.isBlank()) {
			throw new IllegalArgumentException("Theme configuration JSON must not be empty");
		}
		if (rawJson.getBytes(StandardCharsets.UTF_8).length > MAX_THEME_JSON_BYTES) {
			throw new IllegalArgumentException(
					"Theme configuration exceeds maximum size of " + MAX_THEME_JSON_BYTES + " bytes");
		}
		String trimmed = rawJson.trim();
		if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
			throw new IllegalArgumentException("Theme configuration must be a JSON object");
		}
		try {
			BrandingThemeConfig parsed = MAPPER.readValue(trimmed, BrandingThemeConfig.class);
			if (parsed == null) {
				throw new IllegalArgumentException("Theme configuration must not be null");
			}
			return BrandingThemeConfig.validateAndNormalize(parsed);
		}
		catch (JacksonException ex) {
			throw new IllegalArgumentException("Invalid theme configuration JSON", ex);
		}
	}

	public static String presetsToJson() {
		try {
			return MAPPER.writeValueAsString(BrandingThemePresets.all());
		}
		catch (JacksonException ex) {
			throw new IllegalStateException("Failed to serialize branding theme presets", ex);
		}
	}

	public static String fontsToJson() {
		List<Map<String, Object>> catalog = new ArrayList<>(BrandingFontFamily.values().length);
		for (BrandingFontFamily font : BrandingFontFamily.values()) {
			Map<String, Object> item = new LinkedHashMap<>();
			item.put("name", font.name());
			item.put("id", font.id());
			item.put("displayName", font.displayName());
			item.put("category", font.category());
			item.put("cssFamily", font.cssFamily());
			item.put("fontWeightRange", font.fontWeightRange());
			item.put("latinFontPath", font.latinFontPath());
			item.put("latinExtFontPath", font.latinExtFontPath());
			item.put("selfHosted", font.isSelfHosted());
			catalog.add(item);
		}
		try {
			return MAPPER.writeValueAsString(catalog);
		}
		catch (JacksonException ex) {
			throw new IllegalStateException("Failed to serialize branding font catalog", ex);
		}
	}

	public static String toJson(Map<String, Object> payload) {
		try {
			return MAPPER.writeValueAsString(payload);
		}
		catch (JacksonException ex) {
			throw new IllegalStateException("Failed to serialize branding payload", ex);
		}
	}

	public static String toJson(List<?> payload) {
		try {
			return MAPPER.writeValueAsString(payload);
		}
		catch (JacksonException ex) {
			throw new IllegalStateException("Failed to serialize branding payload", ex);
		}
	}

	public static String textOverridesToJson(@Nullable BrandingTextOverrides overrides) {
		if (overrides == null || overrides.isEmpty()) {
			return EMPTY_OBJECT_JSON;
		}
		try {
			String json = MAPPER.writeValueAsString(overrides);
			if (json.getBytes(StandardCharsets.UTF_8).length > BrandingTextOverrides.MAX_JSON_BYTES) {
				throw new IllegalArgumentException(
						"Text overrides payload exceeds maximum size of " + BrandingTextOverrides.MAX_JSON_BYTES + " bytes");
			}
			return json;
		}
		catch (JacksonException ex) {
			throw new IllegalStateException("Failed to serialize branding text overrides", ex);
		}
	}

	public static BrandingTextOverrides textOverridesFromJson(@Nullable String rawJson) {
		if (rawJson == null || rawJson.isBlank() || EMPTY_OBJECT_JSON.equals(rawJson.trim())) {
			return BrandingTextOverrides.empty();
		}
		try {
			BrandingTextOverrides parsed = MAPPER.readValue(rawJson, BrandingTextOverrides.class);
			return parsed == null || parsed.isEmpty() ? BrandingTextOverrides.empty() : parsed;
		}
		catch (JacksonException ex) {
			return BrandingTextOverrides.empty();
		}
	}

	/**
	 * Strictly parses a user-supplied JSON payload into a {@link BrandingTextOverrides},
	 * rejecting missing, oversized, malformed, non-object, or non-string field values with
	 * an {@link IllegalArgumentException}. An empty JSON object ({@code {}}) clears all
	 * overrides cleanly.
	 */
	public static BrandingTextOverrides parseStrictTextOverrides(@Nullable String rawJson) {
		if (rawJson == null || rawJson.isBlank()) {
			throw new IllegalArgumentException("Text overrides JSON must not be empty");
		}
		if (rawJson.getBytes(StandardCharsets.UTF_8).length > BrandingTextOverrides.MAX_JSON_BYTES) {
			throw new IllegalArgumentException(
					"Text overrides payload exceeds maximum size of " + BrandingTextOverrides.MAX_JSON_BYTES + " bytes");
		}
		String trimmed = rawJson.trim();
		if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
			throw new IllegalArgumentException("Text overrides must be a JSON object");
		}
		try {
			JsonNode root = MAPPER.readTree(trimmed);
			if (root == null || !root.isObject()) {
				throw new IllegalArgumentException("Text overrides must be a JSON object");
			}
			Map<String, Map<String, Map<String, String>>> raw = new LinkedHashMap<>();
			for (Map.Entry<String, JsonNode> localeEntry : root.properties()) {
				String localeKey = localeEntry.getKey();
				JsonNode screensNode = localeEntry.getValue();
				if (screensNode == null || screensNode.isNull()) {
					continue;
				}
				if (!screensNode.isObject()) {
					throw new IllegalArgumentException(
							"Text overrides for locale '" + localeKey + "' must be a JSON object");
				}
				Map<String, Map<String, String>> screens = new LinkedHashMap<>();
				for (Map.Entry<String, JsonNode> screenEntry : screensNode.properties()) {
					String screenKey = screenEntry.getKey();
					JsonNode fieldsNode = screenEntry.getValue();
					if (fieldsNode == null || fieldsNode.isNull()) {
						continue;
					}
					if (!fieldsNode.isObject()) {
						throw new IllegalArgumentException(
								"Text overrides for screen '" + screenKey + "' must be a JSON object");
					}
					Map<String, String> fields = new LinkedHashMap<>();
					for (Map.Entry<String, JsonNode> fieldEntry : fieldsNode.properties()) {
						String fieldKey = fieldEntry.getKey();
						JsonNode valueNode = fieldEntry.getValue();
						if (valueNode == null || valueNode.isNull()) {
							continue;
						}
						if (!valueNode.isString()) {
							throw new IllegalArgumentException(
									"Text override '" + screenKey + "." + fieldKey + "' must be a string");
						}
						fields.put(fieldKey, valueNode.asString());
					}
					screens.put(screenKey, fields);
				}
				raw.put(localeKey, screens);
			}
			return BrandingTextOverrides.validateAndNormalize(BrandingTextOverrides.of(raw));
		}
		catch (JacksonException ex) {
			throw new IllegalArgumentException("Invalid text overrides JSON", ex);
		}
	}

}
