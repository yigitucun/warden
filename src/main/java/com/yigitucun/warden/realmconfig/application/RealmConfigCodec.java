package com.yigitucun.warden.realmconfig.application;

import java.nio.charset.StandardCharsets;

import com.fasterxml.jackson.annotation.JsonInclude;
import org.snakeyaml.engine.v2.api.LoadSettings;
import org.springframework.aot.hint.annotation.RegisterReflectionForBinding;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.dataformat.yaml.YAMLFactory;
import tools.jackson.dataformat.yaml.YAMLMapper;
import tools.jackson.dataformat.yaml.YAMLWriteFeature;

@Component
@RegisterReflectionForBinding(RealmConfigDocument.class)
public class RealmConfigCodec {

	public static final int MAX_PAYLOAD_BYTES = 1_048_576; // 1 MiB
	private static final int MAX_NESTING_DEPTH = 32;
	private static final int MAX_STRING_LENGTH = 131_072;

	private final JsonMapper jsonMapper;
	private final YAMLMapper yamlMapper;

	public RealmConfigCodec() {
		StreamReadConstraints readConstraints = StreamReadConstraints.builder()
				.maxNestingDepth(MAX_NESTING_DEPTH)
				.maxStringLength(MAX_STRING_LENGTH)
				.maxDocumentLength(MAX_PAYLOAD_BYTES)
				.build();

		JsonFactory jsonFactory = JsonFactory.builder()
				.streamReadConstraints(readConstraints)
				.build();

		this.jsonMapper = JsonMapper.builder(jsonFactory)
				.enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
				.enable(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES)
				.enable(SerializationFeature.INDENT_OUTPUT)
				.changeDefaultPropertyInclusion(incl -> incl.withValueInclusion(JsonInclude.Include.NON_NULL))
				.build();

		LoadSettings loadSettings = LoadSettings.builder()
				.setAllowDuplicateKeys(false)
				.setAllowRecursiveKeys(false)
				.setMaxAliasesForCollections(0)
				.setCodePointLimit(MAX_PAYLOAD_BYTES)
				.build();

		YAMLFactory yamlFactory = YAMLFactory.builder()
				.streamReadConstraints(readConstraints)
				.loadSettings(loadSettings)
				.build();

		this.yamlMapper = YAMLMapper.builder(yamlFactory)
				.disable(YAMLWriteFeature.WRITE_DOC_START_MARKER)
				.enable(YAMLWriteFeature.MINIMIZE_QUOTES)
				.enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
				.enable(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES)
				.changeDefaultPropertyInclusion(incl -> incl.withValueInclusion(JsonInclude.Include.NON_NULL))
				.build();
	}

	public String serialize(RealmConfigDocument document, RealmExportFormat format) {
		if (document == null) {
			throw new RealmConfigException("Realm configuration document must not be null");
		}
		RealmExportFormat effectiveFormat = format != null ? format : RealmExportFormat.JSON;
		try {
			return switch (effectiveFormat) {
				case JSON -> this.jsonMapper.writeValueAsString(document);
				case YAML -> this.yamlMapper.writeValueAsString(document);
			};
		}
		catch (JacksonException ex) {
			throw new RealmConfigException("Failed to serialize realm configuration as " + effectiveFormat.key(), ex);
		}
	}

	public RealmConfigDocument parse(byte[] payload, RealmExportFormat format) {
		if (payload == null || payload.length == 0) {
			throw new RealmConfigException("Configuration payload must not be empty");
		}
		if (payload.length > MAX_PAYLOAD_BYTES) {
			throw new RealmConfigException("Configuration payload exceeds maximum allowed size of "
					+ (MAX_PAYLOAD_BYTES / 1024) + " KiB");
		}
		return parse(new String(payload, StandardCharsets.UTF_8), format);
	}

	public RealmConfigDocument parse(String content, RealmExportFormat format) {
		if (content == null || content.isBlank()) {
			throw new RealmConfigException("Configuration payload must not be empty");
		}
		if (content.getBytes(StandardCharsets.UTF_8).length > MAX_PAYLOAD_BYTES) {
			throw new RealmConfigException("Configuration payload exceeds maximum allowed size of "
					+ (MAX_PAYLOAD_BYTES / 1024) + " KiB");
		}
		RealmExportFormat effectiveFormat = format != null ? format : RealmExportFormat.JSON;
		try {
			RealmConfigDocument parsed = switch (effectiveFormat) {
				case JSON -> this.jsonMapper.readValue(content, RealmConfigDocument.class);
				case YAML -> this.yamlMapper.readValue(content, RealmConfigDocument.class);
			};
			if (parsed == null) {
				throw new RealmConfigException("Configuration document is empty");
			}
			return parsed;
		}
		catch (JacksonException ex) {
			throw new RealmConfigException("Invalid " + effectiveFormat.key().toUpperCase() + " realm configuration: "
					+ sanitizeParseMessage(ex), ex);
		}
	}

	private static String sanitizeParseMessage(JacksonException ex) {
		String msg = ex.getOriginalMessage();
		if (msg == null || msg.isBlank()) {
			return "malformed document";
		}
		return msg;
	}

}
