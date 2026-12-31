package com.yigitucun.warden.scim.application;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.scim.domain.ScimException;
import com.yigitucun.warden.scim.domain.ScimUserPatchAction;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.JsonNode;

/**
 * Parses RFC 7644 {@code urn:ietf:params:scim:api:messages:2.0:PatchOp} payloads for SCIM Users,
 * including real-world Okta and Microsoft Entra ID conventions (case-insensitive {@code op},
 * path-less object patches, dotted keys inside path-less values, and string-boolean {@code active} values).
 */
public final class ScimPatchParser {

	private static final int MAX_OPERATIONS = 200;
	private static final String CORE_USER_URN_PREFIX = ScimConstants.SCHEMA_CORE_USER.toLowerCase(Locale.ROOT) + ":";
	private static final String ENTERPRISE_USER_URN_PREFIX =
			"urn:ietf:params:scim:schemas:extension:enterprise:2.0:user";

	private static final Pattern EMAIL_VALUE_PATH_PATTERN = Pattern.compile(
			"^emails\\s*\\[\\s*(.+?)\\s*]\\s*(?:\\.\\s*([a-zA-Z0-9_]+))?$",
			Pattern.CASE_INSENSITIVE
	);
	private static final Pattern SIMPLE_EMAIL_PREDICATE_PATTERN = Pattern.compile(
			"^(type|primary)\\s+eq\\s+(?:\"([^\"]*)\"|(true|false))$",
			Pattern.CASE_INSENSITIVE
	);

	private static final Set<String> IGNORED_OPTIONAL_ATTRIBUTES = Set.of(
			"schemas",
			"nickname",
			"profileurl",
			"title",
			"usertype",
			"preferredlanguage",
			"locale",
			"timezone",
			"phonenumbers",
			"ims",
			"photos",
			"addresses",
			"entitlements",
			"roles",
			"x509certificates",
			"groups",
			"name.middlename",
			"name.honorificprefix",
			"name.honorificsuffix"
	);

	private ScimPatchParser() {
	}

	public static List<ScimUserPatchAction> parse(@Nullable JsonNode root) {
		if (root == null || !root.isObject()) {
			throw ScimException.invalidSyntax("SCIM PatchOp payload must be a JSON object.");
		}
		validateSchemas(root);

		JsonNode operationsNode = findFieldIgnoreCase(root, "Operations");
		if (operationsNode == null || !operationsNode.isArray() || operationsNode.isEmpty()) {
			throw ScimException.invalidSyntax("SCIM PatchOp must include a non-empty 'Operations' array.");
		}
		if (operationsNode.size() > MAX_OPERATIONS) {
			throw ScimException.invalidValue("SCIM PatchOp exceeds maximum of " + MAX_OPERATIONS + " operations.");
		}

		List<ScimUserPatchAction> actions = new ArrayList<>();
		for (int i = 0; i < operationsNode.size(); i++) {
			JsonNode opNode = operationsNode.get(i);
			if (opNode == null || !opNode.isObject()) {
				throw ScimException.invalidSyntax("Each entry in 'Operations' must be a JSON object.");
			}
			parseSingleOperation(opNode, actions);
		}
		return List.copyOf(actions);
	}

	private static void validateSchemas(JsonNode root) {
		JsonNode schemasNode = findFieldIgnoreCase(root, "schemas");
		if (schemasNode == null || !schemasNode.isArray() || schemasNode.isEmpty()) {
			throw ScimException.invalidSyntax("SCIM PatchOp must specify 'schemas' containing '" + ScimConstants.SCHEMA_PATCH_OP + "'.");
		}
		boolean hasPatchSchema = false;
		for (JsonNode entry : schemasNode) {
			if (entry != null && entry.isString() && ScimConstants.SCHEMA_PATCH_OP.equals(entry.asString())) {
				hasPatchSchema = true;
				break;
			}
		}
		if (!hasPatchSchema) {
			throw ScimException.invalidSyntax("SCIM PatchOp 'schemas' must include '" + ScimConstants.SCHEMA_PATCH_OP + "'.");
		}
	}

	private static void parseSingleOperation(JsonNode opNode, List<ScimUserPatchAction> actions) {
		JsonNode opField = findFieldIgnoreCase(opNode, "op");
		if (opField == null || !opField.isString() || opField.asString().isBlank()) {
			throw ScimException.invalidValue("Patch operation must specify a valid 'op' (add, replace, or remove).");
		}
		PatchOp op = switch (opField.asString().trim().toLowerCase(Locale.ROOT)) {
			case "add" -> PatchOp.ADD;
			case "replace" -> PatchOp.REPLACE;
			case "remove" -> PatchOp.REMOVE;
			default -> throw ScimException.invalidValue(
					"Unsupported SCIM patch op: '" + opField.asString() + "'. Supported ops: add, replace, remove.");
		};

		JsonNode pathNode = findFieldIgnoreCase(opNode, "path");
		String path = null;
		if (pathNode != null && !pathNode.isNull()) {
			if (!pathNode.isString()) {
				throw ScimException.invalidPath("Patch operation 'path' must be a string.");
			}
			String trimmed = pathNode.asString().trim();
			if (!trimmed.isEmpty()) {
				path = trimmed;
			}
		}

		JsonNode valueNode = findFieldIgnoreCase(opNode, "value");

		if (op == PatchOp.REMOVE) {
			if (path == null) {
				throw ScimException.noTarget("SCIM 'remove' operation requires a non-empty 'path'.");
			}
			applyPathAction(op, path, null, actions);
			return;
		}

		if (valueNode == null) {
			throw ScimException.invalidValue("SCIM '" + op.name().toLowerCase(Locale.ROOT) + "' operation requires a 'value'.");
		}

		if (path == null) {
			if (!valueNode.isObject()) {
				throw ScimException.invalidValue("Path-less SCIM patch operation 'value' must be a JSON object.");
			}
			for (Map.Entry<String, JsonNode> entry : valueNode.properties()) {
				String key = entry.getKey();
				if (key == null || key.isBlank()) {
					continue;
				}
				applyPathAction(op, key.trim(), entry.getValue(), actions);
			}
			return;
		}

		applyPathAction(op, path, valueNode, actions);
	}

	private static void applyPathAction(
			PatchOp op,
			String rawPath,
			@Nullable JsonNode valueNode,
			List<ScimUserPatchAction> actions
	) {
		String stripped = stripCoreUserUrnPrefix(rawPath);
		String lower = stripped.toLowerCase(Locale.ROOT);

		if (lower.equals("id") || lower.equals("meta") || lower.startsWith("meta.")) {
			throw ScimException.mutability("Attribute '" + rawPath + "' is immutable and cannot be modified.");
		}

		if (lower.startsWith(ENTERPRISE_USER_URN_PREFIX)) {
			return;
		}

		if (lower.startsWith("emails[")) {
			handleEmailsValuePath(op, stripped, rawPath, valueNode, actions);
			return;
		}

		if (lower.contains("[") || lower.contains("]")) {
			throw ScimException.invalidPath("Unsupported or malformed SCIM patch path: '" + rawPath + "'.");
		}

		switch (lower) {
			case "username" -> {
				if (op == PatchOp.REMOVE) {
					throw ScimException.invalidValue("Required attribute 'userName' cannot be removed.");
				}
				String val = requireNonBlankString(valueNode, "userName");
				actions.add(new ScimUserPatchAction.SetUserName(val));
			}
			case "externalid" -> {
				if (op == PatchOp.REMOVE || isNullOrMissing(valueNode)) {
					actions.add(new ScimUserPatchAction.SetExternalId(null));
				}
				else {
					actions.add(new ScimUserPatchAction.SetExternalId(extractOptionalString(valueNode, "externalId")));
				}
			}
			case "active" -> {
				if (op == PatchOp.REMOVE) {
					throw ScimException.invalidValue("Attribute 'active' cannot be removed.");
				}
				actions.add(new ScimUserPatchAction.SetActive(parseActiveBoolean(valueNode)));
			}
			case "name" -> {
				if (op == PatchOp.REMOVE || isNullOrMissing(valueNode)) {
					actions.add(new ScimUserPatchAction.ClearName());
				}
				else {
					if (!valueNode.isObject()) {
						throw ScimException.invalidValue("Attribute 'name' must be a JSON object.");
					}
					JsonNode givenNode = findFieldIgnoreCase(valueNode, "givenName");
					JsonNode familyNode = findFieldIgnoreCase(valueNode, "familyName");
					JsonNode formattedNode = findFieldIgnoreCase(valueNode, "formatted");
					if (givenNode != null) {
						actions.add(new ScimUserPatchAction.SetGivenName(extractOptionalString(givenNode, "name.givenName")));
					}
					if (familyNode != null) {
						actions.add(new ScimUserPatchAction.SetFamilyName(extractOptionalString(familyNode, "name.familyName")));
					}
					if (givenNode == null && familyNode == null && formattedNode != null) {
						actions.add(new ScimUserPatchAction.SetFormattedName(
								extractOptionalString(formattedNode, "name.formatted")));
					}
				}
			}
			case "name.givenname" -> {
				if (op == PatchOp.REMOVE || isNullOrMissing(valueNode)) {
					actions.add(new ScimUserPatchAction.SetGivenName(null));
				}
				else {
					actions.add(new ScimUserPatchAction.SetGivenName(extractOptionalString(valueNode, "name.givenName")));
				}
			}
			case "name.familyname" -> {
				if (op == PatchOp.REMOVE || isNullOrMissing(valueNode)) {
					actions.add(new ScimUserPatchAction.SetFamilyName(null));
				}
				else {
					actions.add(new ScimUserPatchAction.SetFamilyName(extractOptionalString(valueNode, "name.familyName")));
				}
			}
			case "name.formatted", "displayname" -> {
				if (op == PatchOp.REMOVE || isNullOrMissing(valueNode)) {
					actions.add(new ScimUserPatchAction.ClearName());
				}
				else {
					actions.add(new ScimUserPatchAction.SetFormattedName(extractOptionalString(valueNode, rawPath)));
				}
			}
			case "emails", "emails.value" -> {
				if (op == PatchOp.REMOVE || isNullOrMissing(valueNode)) {
					actions.add(new ScimUserPatchAction.SetEmail(null));
				}
				else {
					actions.add(new ScimUserPatchAction.SetEmail(extractEmailValue(valueNode)));
				}
			}
			default -> {
				if (isIgnoredOptionalAttribute(lower)) {
					return;
				}
				throw ScimException.invalidPath("Unsupported SCIM patch path: '" + rawPath + "'.");
			}
		}
	}

	private static void handleEmailsValuePath(
			PatchOp op,
			String strippedPath,
			String rawPath,
			@Nullable JsonNode valueNode,
			List<ScimUserPatchAction> actions
	) {
		Matcher matcher = EMAIL_VALUE_PATH_PATTERN.matcher(strippedPath);
		if (!matcher.matches()) {
			throw ScimException.invalidPath("Malformed emails patch path: '" + rawPath + "'.");
		}
		String predicate = matcher.group(1).trim();
		String subAttr = matcher.group(2);
		if (subAttr != null && !"value".equalsIgnoreCase(subAttr)
				&& !"primary".equalsIgnoreCase(subAttr)
				&& !"type".equalsIgnoreCase(subAttr)) {
			throw ScimException.invalidPath("Unsupported emails sub-attribute '" + subAttr + "' in patch path.");
		}

		boolean targetsPrimaryWorkEmail = evaluateEmailPatchPredicate(predicate, rawPath);
		if (!targetsPrimaryWorkEmail) {
			// Non-work / non-primary email filter does not overwrite the user's primary work email.
			return;
		}
		if (subAttr != null && !"value".equalsIgnoreCase(subAttr)) {
			// Updating type/primary metadata on the sole stored work email is a safe no-op.
			return;
		}
		if (op == PatchOp.REMOVE || isNullOrMissing(valueNode)) {
			actions.add(new ScimUserPatchAction.SetEmail(null));
		}
		else {
			actions.add(new ScimUserPatchAction.SetEmail(extractEmailValue(valueNode)));
		}
	}

	private static boolean evaluateEmailPatchPredicate(String predicate, String rawPath) {
		String[] parts = predicate.split("(?i)\\s+and\\s+");
		boolean matched = true;
		for (String part : parts) {
			Matcher pm = SIMPLE_EMAIL_PREDICATE_PATTERN.matcher(part.trim());
			if (!pm.matches()) {
				throw ScimException.invalidPath("Unsupported emails filter expression in patch path: '" + rawPath + "'.");
			}
			String attr = pm.group(1).toLowerCase(Locale.ROOT);
			String quotedVal = pm.group(2);
			String boolVal = pm.group(3);
			if ("type".equals(attr)) {
				if (quotedVal == null) {
					throw ScimException.invalidPath("Expected quoted string for 'type' in patch path: '" + rawPath + "'.");
				}
				matched = matched && "work".equalsIgnoreCase(quotedVal);
			}
			else if ("primary".equals(attr)) {
				String rawBool = boolVal != null ? boolVal : quotedVal;
				if ("true".equalsIgnoreCase(rawBool)) {
					matched = matched && true;
				}
				else if ("false".equalsIgnoreCase(rawBool)) {
					matched = false;
				}
				else {
					throw ScimException.invalidPath("Expected boolean for 'primary' in patch path: '" + rawPath + "'.");
				}
			}
		}
		return matched;
	}

	/**
	 * Parses SCIM {@code active} value, supporting both JSON booleans and Microsoft Entra ID's
	 * string-encoded booleans ({@code "True"} / {@code "False"}).
	 */
	public static boolean parseActiveBoolean(@Nullable JsonNode valueNode) {
		if (valueNode == null || valueNode.isNull()) {
			throw ScimException.invalidValue("Attribute 'active' must be a boolean.");
		}
		if (valueNode.isBoolean()) {
			return valueNode.asBoolean();
		}
		if (valueNode.isString()) {
			String trimmed = valueNode.asString().trim();
			if ("true".equalsIgnoreCase(trimmed)) {
				return true;
			}
			if ("false".equalsIgnoreCase(trimmed)) {
				return false;
			}
		}
		throw ScimException.invalidValue("Attribute 'active' must be a boolean (true/false).");
	}

	public static @Nullable String extractEmailValue(@Nullable JsonNode valueNode) {
		if (valueNode == null || valueNode.isNull()) {
			return null;
		}
		if (valueNode.isString()) {
			return blankToNull(valueNode.asString());
		}
		if (valueNode.isObject()) {
			JsonNode val = findFieldIgnoreCase(valueNode, "value");
			return val == null || val.isNull() ? null : extractOptionalString(val, "emails.value");
		}
		if (valueNode.isArray()) {
			String primaryEmail = null;
			String workEmail = null;
			String firstEmail = null;
			for (JsonNode item : valueNode) {
				if (item == null || item.isNull()) {
					continue;
				}
				if (item.isString()) {
					String v = blankToNull(item.asString());
					if (v != null && firstEmail == null) {
						firstEmail = v;
					}
					continue;
				}
				if (!item.isObject()) {
					throw ScimException.invalidValue("Each entry in 'emails' must be an object.");
				}
				JsonNode valNode = findFieldIgnoreCase(item, "value");
				if (valNode == null || valNode.isNull()) {
					continue;
				}
				String val = extractOptionalString(valNode, "emails.value");
				if (val == null) {
					continue;
				}
				if (firstEmail == null) {
					firstEmail = val;
				}
				JsonNode primaryNode = findFieldIgnoreCase(item, "primary");
				boolean isPrimary = primaryNode != null && (
						(primaryNode.isBoolean() && primaryNode.asBoolean())
								|| (primaryNode.isString() && "true".equalsIgnoreCase(primaryNode.asString().trim()))
				);
				if (isPrimary && primaryEmail == null) {
					primaryEmail = val;
				}
				JsonNode typeNode = findFieldIgnoreCase(item, "type");
				if (typeNode != null && typeNode.isString()
						&& "work".equalsIgnoreCase(typeNode.asString().trim())
						&& workEmail == null) {
					workEmail = val;
				}
			}
			if (primaryEmail != null) {
				return primaryEmail;
			}
			if (workEmail != null) {
				return workEmail;
			}
			return firstEmail;
		}
		throw ScimException.invalidValue("Invalid value type for 'emails'.");
	}

	private static boolean isIgnoredOptionalAttribute(String lowerPath) {
		if (IGNORED_OPTIONAL_ATTRIBUTES.contains(lowerPath)) {
			return true;
		}
		int dotIdx = lowerPath.indexOf('.');
		if (dotIdx > 0) {
			String rootAttr = lowerPath.substring(0, dotIdx);
			return IGNORED_OPTIONAL_ATTRIBUTES.contains(rootAttr);
		}
		return false;
	}

	private static String stripCoreUserUrnPrefix(String rawPath) {
		String lower = rawPath.toLowerCase(Locale.ROOT);
		if (lower.startsWith(CORE_USER_URN_PREFIX)) {
			return rawPath.substring(CORE_USER_URN_PREFIX.length());
		}
		return rawPath;
	}

	private static boolean isNullOrMissing(@Nullable JsonNode node) {
		return node == null || node.isNull();
	}

	private static String requireNonBlankString(@Nullable JsonNode node, String fieldName) {
		if (node == null || !node.isString() || node.asString().isBlank()) {
			throw ScimException.invalidValue("Attribute '" + fieldName + "' must be a non-empty string.");
		}
		return node.asString().trim();
	}

	private static @Nullable String extractOptionalString(@Nullable JsonNode node, String fieldName) {
		if (node == null || node.isNull()) {
			return null;
		}
		if (!node.isString()) {
			throw ScimException.invalidValue("Attribute '" + fieldName + "' must be a string.");
		}
		return blankToNull(node.asString());
	}

	private static @Nullable String blankToNull(@Nullable String value) {
		if (value == null || value.isBlank()) {
			return null;
		}
		return value.trim();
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

	private enum PatchOp {
		ADD,
		REPLACE,
		REMOVE
	}

}
