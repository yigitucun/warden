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
	private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();

	private WardenToastHeaders() {
	}

	/**
	 * Escapes every UTF-16 code unit above {@code 0x7F} as a lowercase JSON Unicode escape
	 * ({@code \u005cuXXXX}) so serialized JSON payloads remain strictly 7-bit ASCII (RFC 8259)
	 * and cannot be dropped by servlet containers such as Tomcat 11 enforcing ISO-8859-1 response
	 * header encoding.
	 */
	public static String escapeNonAscii(String json) {
		if (json == null || json.isEmpty()) {
			return json;
		}
		StringBuilder escaped = null;
		int length = json.length();
		for (int i = 0; i < length; i++) {
			char c = json.charAt(i);
			if (c > 0x7F) {
				if (escaped == null) {
					escaped = new StringBuilder(length + 16);
					escaped.append(json, 0, i);
				}
				escaped.append("\\u");
				escaped.append(HEX_DIGITS[(c >>> 12) & 0xF]);
				escaped.append(HEX_DIGITS[(c >>> 8) & 0xF]);
				escaped.append(HEX_DIGITS[(c >>> 4) & 0xF]);
				escaped.append(HEX_DIGITS[c & 0xF]);
			}
			else if (escaped != null) {
				escaped.append(c);
			}
		}
		return (escaped != null) ? escaped.toString() : json;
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
		return escapeNonAscii(JSON_MAPPER.writeValueAsString(root));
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
