package com.yigitucun.warden.scim.application;

import java.util.Map;
import java.util.regex.Pattern;

import com.yigitucun.warden.scim.application.ScimUserModels.ParsedName;
import com.yigitucun.warden.scim.application.ScimUserModels.ScimUserInput;
import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.scim.domain.ScimException;
import com.yigitucun.warden.user.application.UserIdentifierNormalizer;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.JsonNode;

/**
 * Parses RFC 7643 SCIM User JSON payloads for {@code POST /Users} and {@code PUT /Users/{id}}.
 */
public final class ScimUserPayloadParser {

	private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^\\s@]+@[^\\s@.]+(?:\\.[^\\s@.]+)+$");

	private ScimUserPayloadParser() {
	}

	public static ScimUserInput parse(@Nullable JsonNode root) {
		if (root == null || !root.isObject()) {
			throw ScimException.invalidSyntax("SCIM User payload must be a JSON object.");
		}

		JsonNode schemasNode = findFieldIgnoreCase(root, "schemas");
		if (schemasNode != null && !schemasNode.isNull()) {
			if (!schemasNode.isArray() || schemasNode.isEmpty()) {
				throw ScimException.invalidSyntax("SCIM User 'schemas' must be a non-empty array.");
			}
			boolean hasUserSchema = false;
			for (JsonNode entry : schemasNode) {
				if (entry != null && entry.isString() && ScimConstants.SCHEMA_CORE_USER.equals(entry.asString())) {
					hasUserSchema = true;
					break;
				}
			}
			if (!hasUserSchema) {
				throw ScimException.invalidSyntax(
						"SCIM User 'schemas' must include '" + ScimConstants.SCHEMA_CORE_USER + "'.");
			}
		}

		JsonNode userNameNode = findFieldIgnoreCase(root, "userName");
		if (userNameNode == null || !userNameNode.isString() || userNameNode.asString().isBlank()) {
			throw ScimException.invalidValue("Attribute 'userName' is required and must be a non-empty string.");
		}
		String userName = userNameNode.asString().trim();

		JsonNode externalIdNode = findFieldIgnoreCase(root, "externalId");
		String externalId = extractOptionalString(externalIdNode, "externalId");

		String firstName = null;
		String lastName = null;
		String formattedFallback = null;
		JsonNode nameNode = findFieldIgnoreCase(root, "name");
		if (nameNode != null && !nameNode.isNull()) {
			if (!nameNode.isObject()) {
				throw ScimException.invalidValue("Attribute 'name' must be a JSON object.");
			}
			firstName = extractOptionalString(findFieldIgnoreCase(nameNode, "givenName"), "name.givenName");
			lastName = extractOptionalString(findFieldIgnoreCase(nameNode, "familyName"), "name.familyName");
			formattedFallback = extractOptionalString(findFieldIgnoreCase(nameNode, "formatted"), "name.formatted");
		}
		if (firstName == null && lastName == null) {
			if (formattedFallback == null) {
				formattedFallback = extractOptionalString(findFieldIgnoreCase(root, "displayName"), "displayName");
			}
			if (formattedFallback != null && !formattedFallback.equals(userName)) {
				ParsedName parsed = ParsedName.splitFormatted(formattedFallback);
				firstName = parsed.firstName();
				lastName = parsed.lastName();
			}
		}

		JsonNode emailsNode = findFieldIgnoreCase(root, "emails");
		String email;
		if (emailsNode != null && !emailsNode.isNull()) {
			email = ScimPatchParser.extractEmailValue(emailsNode);
		}
		else if (EMAIL_PATTERN.matcher(userName).matches()) {
			email = UserIdentifierNormalizer.normalizeEmail(userName);
		}
		else {
			email = null;
		}

		JsonNode activeNode = findFieldIgnoreCase(root, "active");
		Boolean active = (activeNode != null && !activeNode.isNull())
				? ScimPatchParser.parseActiveBoolean(activeNode)
				: null;

		return new ScimUserInput(userName, email, firstName, lastName, externalId, active);
	}

	private static @Nullable String extractOptionalString(@Nullable JsonNode node, String fieldName) {
		if (node == null || node.isNull()) {
			return null;
		}
		if (!node.isString()) {
			throw ScimException.invalidValue("Attribute '" + fieldName + "' must be a string.");
		}
		String trimmed = node.asString().trim();
		return trimmed.isEmpty() ? null : trimmed;
	}

	private static @Nullable JsonNode findFieldIgnoreCase(JsonNode objectNode, String name) {
		JsonNode exact = objectNode.get(name);
		if (exact != null) {
			return exact;
		}
		for (Map.Entry<String, JsonNode> entry : objectNode.properties()) {
			if (name.equalsIgnoreCase(entry.getKey())) {
				return entry.getValue();
			}
		}
		return null;
	}

}
