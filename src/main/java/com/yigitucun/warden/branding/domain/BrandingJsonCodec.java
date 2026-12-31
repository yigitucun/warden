package com.yigitucun.warden.branding.domain;

import java.nio.charset.StandardCharsets;

import com.fasterxml.jackson.annotation.JsonInclude;
import org.jspecify.annotations.Nullable;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * Jackson 3 JSONB serializer/deserializer for {@link BrandingThemeConfig} and
 * {@link BrandingTextOverrides}.
 */
public final class BrandingJsonCodec {

	public static final String EMPTY_OBJECT_JSON = "{}";
	public static final int MAX_THEME_JSON_BYTES = 32_768;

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
			return BrandingThemeConfig.empty();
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

}
