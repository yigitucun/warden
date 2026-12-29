package com.yigitucun.warden.client.domain;

import java.util.List;

import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

public final class ClaimTemplateCodec {

	public static final String EMPTY_RULES_JSON = "[]";

	private static final JsonMapper MAPPER = JsonMapper.builder().build();
	private static final TypeReference<List<ClaimTemplateRule>> RULE_LIST_TYPE = new TypeReference<>() {
	};

	private ClaimTemplateCodec() {
	}

	public static String toJson(List<ClaimTemplateRule> rules) {
		if (rules == null || rules.isEmpty()) {
			return EMPTY_RULES_JSON;
		}
		try {
			return MAPPER.writeValueAsString(rules);
		}
		catch (JacksonException ex) {
			throw new IllegalStateException("Failed to serialize claim templates", ex);
		}
	}

	public static List<ClaimTemplateRule> fromJson(String rawJson) {
		if (rawJson == null || rawJson.isBlank() || EMPTY_RULES_JSON.equals(rawJson.trim())) {
			return List.of();
		}
		try {
			List<ClaimTemplateRule> parsed = MAPPER.readValue(rawJson, RULE_LIST_TYPE);
			return parsed == null ? List.of() : List.copyOf(parsed);
		}
		catch (JacksonException ex) {
			return List.of();
		}
	}

}
