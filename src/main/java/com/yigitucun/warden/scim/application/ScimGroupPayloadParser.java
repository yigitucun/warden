package com.yigitucun.warden.scim.application;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

import com.yigitucun.warden.scim.application.ScimGroupModels.ScimGroupInput;
import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.scim.domain.ScimException;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.JsonNode;

/**
 * Parses RFC 7643 SCIM Group JSON payloads for {@code POST /Groups} and {@code PUT /Groups/{id}}.
 */
public final class ScimGroupPayloadParser {

	static final int MAX_MEMBERS_PER_REQUEST = 10_000;

	private ScimGroupPayloadParser() {
	}

	public static ScimGroupInput parse(@Nullable JsonNode root) {
		if (root == null || !root.isObject()) {
			throw ScimException.invalidSyntax("SCIM Group payload must be a JSON object.");
		}

		JsonNode schemasNode = findFieldIgnoreCase(root, "schemas");
		if (schemasNode != null && !schemasNode.isNull()) {
			if (!schemasNode.isArray() || schemasNode.isEmpty()) {
				throw ScimException.invalidSyntax("SCIM Group 'schemas' must be a non-empty array.");
			}
			boolean hasGroupSchema = false;
			for (JsonNode entry : schemasNode) {
				if (entry != null && entry.isString() && ScimConstants.SCHEMA_CORE_GROUP.equals(entry.asString())) {
					hasGroupSchema = true;
					break;
				}
			}
			if (!hasGroupSchema) {
				throw ScimException.invalidSyntax(
						"SCIM Group 'schemas' must include '" + ScimConstants.SCHEMA_CORE_GROUP + "'.");
			}
		}

		JsonNode displayNameNode = findFieldIgnoreCase(root, "displayName");
		if (displayNameNode == null || !displayNameNode.isString() || displayNameNode.asString().isBlank()) {
			throw ScimException.invalidValue("Attribute 'displayName' is required and must be a non-empty string.");
		}
		String displayName = displayNameNode.asString().trim();

		JsonNode externalIdNode = findFieldIgnoreCase(root, "externalId");
		String externalId = extractOptionalString(externalIdNode, "externalId");

		JsonNode membersNode = findFieldIgnoreCase(root, "members");
		List<String> memberValues = parseMembersArray(membersNode);

		return new ScimGroupInput(displayName, externalId, memberValues);
	}

	static List<String> parseMembersArray(@Nullable JsonNode membersNode) {
		if (membersNode == null || membersNode.isNull()) {
			return List.of();
		}
		if (!membersNode.isArray()) {
			throw ScimException.invalidValue("Attribute 'members' must be a JSON array.");
		}
		if (membersNode.size() > MAX_MEMBERS_PER_REQUEST) {
			throw ScimException.invalidValue(
					"Attribute 'members' exceeds maximum of " + MAX_MEMBERS_PER_REQUEST + " entries per request.");
		}
		LinkedHashSet<String> ids = new LinkedHashSet<>();
		for (JsonNode item : membersNode) {
			ids.add(extractMemberValueFromObject(item));
		}
		return List.copyOf(ids);
	}

	static List<String> parseMembersArrayOrSingle(@Nullable JsonNode valueNode) {
		if (valueNode == null || valueNode.isNull()) {
			return List.of();
		}
		if (valueNode.isArray()) {
			return parseMembersArray(valueNode);
		}
		if (valueNode.isObject()) {
			return List.of(extractMemberValueFromObject(valueNode));
		}
		throw ScimException.invalidValue("Attribute 'members' value must be an array or a member object.");
	}

	private static String extractMemberValueFromObject(@Nullable JsonNode item) {
		if (item == null || !item.isObject()) {
			throw ScimException.invalidValue("Each entry in 'members' must be a JSON object containing 'value'.");
		}
		JsonNode typeNode = findFieldIgnoreCase(item, "type");
		if (typeNode != null && !typeNode.isNull()) {
			if (!typeNode.isString()) {
				throw ScimException.invalidValue("Member 'type' must be a string.");
			}
			String type = typeNode.asString().trim();
			if (!type.isEmpty() && !"User".equalsIgnoreCase(type)) {
				throw ScimException.invalidValue("Only 'User' group members are supported, got type: '" + type + "'.");
			}
		}
		JsonNode valNode = findFieldIgnoreCase(item, "value");
		if (valNode == null || !valNode.isString() || valNode.asString().isBlank()) {
			throw ScimException.invalidValue("Each entry in 'members' must include a non-empty string 'value'.");
		}
		return valNode.asString().trim();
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

	static @Nullable JsonNode findFieldIgnoreCase(JsonNode objectNode, String name) {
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
