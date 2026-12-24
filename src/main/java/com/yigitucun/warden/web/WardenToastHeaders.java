package com.yigitucun.warden.web;

import jakarta.servlet.http.HttpServletResponse;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * Safely writes and merges {@code HX-Trigger} response headers carrying {@code warden:toast}
 * payloads using Jackson so HTMX partial mutations can trigger Basecoat Toast notifications
 * without clobbering existing triggers.
 */
public final class WardenToastHeaders {

	public static final String HX_TRIGGER_HEADER = "HX-Trigger";
	public static final String TOAST_EVENT_NAME = "warden:toast";

	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	private WardenToastHeaders() {
	}

	public static void addSuccess(HttpServletResponse response, String title) {
		addToast(response, "success", title, null);
	}

	public static void addSuccess(HttpServletResponse response, String title, String description) {
		addToast(response, "success", title, description);
	}

	public static void addToast(HttpServletResponse response, String category, String title, String description) {
		if (response == null || title == null || title.isBlank()) {
			return;
		}
		String existing = response.getHeader(HX_TRIGGER_HEADER);
		String merged = mergeTriggerHeader(existing, category, title, description);
		response.setHeader(HX_TRIGGER_HEADER, merged);
	}

	public static String mergeTriggerHeader(String existingHeader, String category, String title, String description) {
		ObjectNode root = parseExistingTriggers(existingHeader);
		ObjectNode toastNode = JSON_MAPPER.createObjectNode();
		toastNode.put("category", (category == null || category.isBlank()) ? "info" : category);
		toastNode.put("title", title);
		if (description != null && !description.isBlank()) {
			toastNode.put("description", description);
		}
		root.set(TOAST_EVENT_NAME, toastNode);
		return JSON_MAPPER.writeValueAsString(root);
	}

	private static ObjectNode parseExistingTriggers(String existingHeader) {
		if (existingHeader == null || existingHeader.isBlank()) {
			return JSON_MAPPER.createObjectNode();
		}
		String trimmed = existingHeader.trim();
		if (trimmed.startsWith("{")) {
			try {
				JsonNode parsed = JSON_MAPPER.readTree(trimmed);
				if (parsed instanceof ObjectNode objectNode) {
					return objectNode;
				}
			}
			catch (JacksonException ignored) {
				// Fall through to empty object if existing header was not valid JSON
			}
			return JSON_MAPPER.createObjectNode();
		}
		ObjectNode root = JSON_MAPPER.createObjectNode();
		for (String part : trimmed.split(",")) {
			String eventName = part.trim();
			if (!eventName.isEmpty()) {
				root.put(eventName, "");
			}
		}
		return root;
	}

}
