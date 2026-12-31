package com.yigitucun.warden.scim.application;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.scim.domain.ScimException;
import com.yigitucun.warden.scim.domain.ScimGroupPatchAction;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.JsonNode;

/**
 * Parses RFC 7644 {@code urn:ietf:params:scim:api:messages:2.0:PatchOp} payloads for SCIM Groups,
 * supporting all Okta and Microsoft Entra ID conventions:
 * <ul>
 *   <li>Case-insensitive {@code op} ({@code add}, {@code replace}, {@code remove}).</li>
 *   <li>Explicit path and path-less object patches for {@code displayName}, {@code externalId}, and {@code members}.</li>
 *   <li>{@code members} add with value array, single object, or path-less object.</li>
 *   <li>{@code members} remove via value-filter path ({@code members[value eq "..."]} / single quotes / case-insensitive / {@code or} / {@code and type eq "User"}),
 *       Entra ID value-array body ({@code path:"members", value:[...]}), and clear-all ({@code path:"members"} with no value).</li>
 *   <li>{@code members} replace with value array, single object, or null.</li>
 * </ul>
 */
public final class ScimGroupPatchParser {

	private static final int MAX_OPERATIONS = 200;
	private static final String CORE_GROUP_URN_PREFIX = ScimConstants.SCHEMA_CORE_GROUP.toLowerCase(Locale.ROOT) + ":";

	private ScimGroupPatchParser() {
	}

	public static List<ScimGroupPatchAction> parse(@Nullable JsonNode root) {
		if (root == null || !root.isObject()) {
			throw ScimException.invalidSyntax("SCIM PatchOp payload must be a JSON object.");
		}
		validateSchemas(root);

		JsonNode operationsNode = ScimGroupPayloadParser.findFieldIgnoreCase(root, "Operations");
		if (operationsNode == null || !operationsNode.isArray() || operationsNode.isEmpty()) {
			throw ScimException.invalidSyntax("SCIM PatchOp must include a non-empty 'Operations' array.");
		}
		if (operationsNode.size() > MAX_OPERATIONS) {
			throw ScimException.invalidValue("SCIM PatchOp exceeds maximum of " + MAX_OPERATIONS + " operations.");
		}

		List<ScimGroupPatchAction> actions = new ArrayList<>();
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
		JsonNode schemasNode = ScimGroupPayloadParser.findFieldIgnoreCase(root, "schemas");
		if (schemasNode == null || !schemasNode.isArray() || schemasNode.isEmpty()) {
			throw ScimException.invalidSyntax(
					"SCIM PatchOp must specify 'schemas' containing '" + ScimConstants.SCHEMA_PATCH_OP + "'.");
		}
		boolean hasPatchSchema = false;
		for (JsonNode entry : schemasNode) {
			if (entry != null && entry.isString() && ScimConstants.SCHEMA_PATCH_OP.equals(entry.asString())) {
				hasPatchSchema = true;
				break;
			}
		}
		if (!hasPatchSchema) {
			throw ScimException.invalidSyntax(
					"SCIM PatchOp 'schemas' must include '" + ScimConstants.SCHEMA_PATCH_OP + "'.");
		}
	}

	private static void parseSingleOperation(JsonNode opNode, List<ScimGroupPatchAction> actions) {
		JsonNode opField = ScimGroupPayloadParser.findFieldIgnoreCase(opNode, "op");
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

		JsonNode pathNode = ScimGroupPayloadParser.findFieldIgnoreCase(opNode, "path");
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

		JsonNode valueNode = ScimGroupPayloadParser.findFieldIgnoreCase(opNode, "value");

		if (op == PatchOp.REMOVE) {
			if (path == null) {
				throw ScimException.noTarget("SCIM 'remove' operation requires a non-empty 'path'.");
			}
			applyRemoveAction(path, valueNode, actions);
			return;
		}

		if (valueNode == null) {
			throw ScimException.invalidValue(
					"SCIM '" + op.name().toLowerCase(Locale.ROOT) + "' operation requires a 'value'.");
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
				applyAddOrReplaceAction(op, key.trim(), entry.getValue(), actions);
			}
			return;
		}

		applyAddOrReplaceAction(op, path, valueNode, actions);
	}

	private static void applyRemoveAction(
			String rawPath,
			@Nullable JsonNode valueNode,
			List<ScimGroupPatchAction> actions
	) {
		String stripped = stripCoreGroupUrnPrefix(rawPath);
		String lower = stripped.toLowerCase(Locale.ROOT);

		if (isImmutablePath(lower)) {
			throw ScimException.mutability("Attribute '" + rawPath + "' is immutable and cannot be modified.");
		}

		if (startsWithMembersBracket(stripped)) {
			List<String> targets = parseMembersValueFilterPath(stripped, rawPath);
			if (!targets.isEmpty()) {
				actions.add(new ScimGroupPatchAction.RemoveMembers(targets));
			}
			return;
		}

		if (lower.contains("[") || lower.contains("]")) {
			throw ScimException.invalidPath("Unsupported or malformed SCIM Group patch path: '" + rawPath + "'.");
		}

		switch (lower) {
			case "displayname" -> throw ScimException.invalidValue("Required attribute 'displayName' cannot be removed.");
			case "externalid" -> actions.add(new ScimGroupPatchAction.SetExternalId(null));
			case "members" -> {
				if (valueNode == null || valueNode.isNull()) {
					actions.add(new ScimGroupPatchAction.ClearMembers());
				}
				else {
					List<String> memberIds = ScimGroupPayloadParser.parseMembersArrayOrSingle(valueNode);
					if (!memberIds.isEmpty()) {
						actions.add(new ScimGroupPatchAction.RemoveMembers(memberIds));
					}
				}
			}
			default -> throw ScimException.invalidPath("Unsupported SCIM Group patch path: '" + rawPath + "'.");
		}
	}

	private static void applyAddOrReplaceAction(
			PatchOp op,
			String rawPath,
			@Nullable JsonNode valueNode,
			List<ScimGroupPatchAction> actions
	) {
		String stripped = stripCoreGroupUrnPrefix(rawPath);
		String lower = stripped.toLowerCase(Locale.ROOT);

		if (isImmutablePath(lower)) {
			throw ScimException.mutability("Attribute '" + rawPath + "' is immutable and cannot be modified.");
		}

		if (lower.contains("[") || lower.contains("]")) {
			throw ScimException.invalidPath("Unsupported or malformed SCIM Group patch path: '" + rawPath + "'.");
		}

		switch (lower) {
			case "schemas" -> {
				// Ignore read-only schemas metadata if echoed inside path-less object values.
			}
			case "displayname" -> {
				String val = requireNonBlankString(valueNode, "displayName");
				actions.add(new ScimGroupPatchAction.SetDisplayName(val));
			}
			case "externalid" -> {
				if (valueNode == null || valueNode.isNull()) {
					actions.add(new ScimGroupPatchAction.SetExternalId(null));
				}
				else {
					actions.add(new ScimGroupPatchAction.SetExternalId(extractOptionalString(valueNode, "externalId")));
				}
			}
			case "members" -> {
				if (op == PatchOp.ADD) {
					if (valueNode == null || valueNode.isNull()) {
						throw ScimException.invalidValue("Attribute 'members' requires a non-null array or object for 'add'.");
					}
					List<String> memberIds = ScimGroupPayloadParser.parseMembersArrayOrSingle(valueNode);
					if (!memberIds.isEmpty()) {
						actions.add(new ScimGroupPatchAction.AddMembers(memberIds));
					}
				}
				else {
					// REPLACE (null or [] clears members via diff)
					List<String> memberIds = (valueNode == null || valueNode.isNull())
							? List.of()
							: ScimGroupPayloadParser.parseMembersArrayOrSingle(valueNode);
					actions.add(new ScimGroupPatchAction.ReplaceMembers(memberIds));
				}
			}
			default -> throw ScimException.invalidPath("Unsupported SCIM Group patch path: '" + rawPath + "'.");
		}
	}

	private static boolean startsWithMembersBracket(String stripped) {
		if (stripped.length() < 8 || !stripped.regionMatches(true, 0, "members", 0, 7)) {
			return false;
		}
		int i = 7;
		while (i < stripped.length() && Character.isWhitespace(stripped.charAt(i))) {
			i++;
		}
		return i < stripped.length() && stripped.charAt(i) == '[';
	}

	/**
	 * Parses {@code members[value eq "<userId>"]} (and variants with single quotes, case-insensitive
	 * attributes/operators, {@code or} lists, and {@code and type eq "User"}) with a linear scanner
	 * that avoids ReDoS and rejects malformed paths with {@code 400 invalidPath}.
	 */
	private static List<String> parseMembersValueFilterPath(String stripped, String rawPath) {
		int openIdx = stripped.indexOf('[');
		if (openIdx < 0 || !stripped.endsWith("]")) {
			throw ScimException.invalidPath("Malformed members filter path: '" + rawPath + "'.");
		}
		String inner = stripped.substring(openIdx + 1, stripped.length() - 1);
		if (inner.isBlank()) {
			throw ScimException.invalidPath("Empty members filter expression in patch path: '" + rawPath + "'.");
		}

		MemberBracketScanner scanner = new MemberBracketScanner(inner, rawPath);
		LinkedHashSet<String> targets = new LinkedHashSet<>();

		while (true) {
			String termUserId = scanner.parseAndTerm();
			if (termUserId != null) {
				targets.add(termUserId);
			}
			scanner.skipWhitespace();
			if (scanner.isAtEnd()) {
				break;
			}
			String combiner = scanner.readIdent();
			if (!"or".equalsIgnoreCase(combiner)) {
				throw ScimException.invalidPath(
						"Unexpected token '" + combiner + "' inside members filter path: '" + rawPath + "'.");
			}
		}

		return List.copyOf(targets);
	}

	private static final class MemberBracketScanner {

		private final String input;
		private final String rawPath;
		private int pos = 0;

		private MemberBracketScanner(String input, String rawPath) {
			this.input = input;
			this.rawPath = rawPath;
		}

		private boolean isAtEnd() {
			return this.pos >= this.input.length();
		}

		private void skipWhitespace() {
			while (this.pos < this.input.length() && Character.isWhitespace(this.input.charAt(this.pos))) {
				this.pos++;
			}
		}

		/**
		 * Parses an {@code and}-conjunction such as {@code value eq "<id>"} or
		 * {@code type eq "User" and value eq "<id>"}. Returns the matched user ID, or {@code null}
		 * if the conjunction is structurally valid but cannot match any User (e.g. {@code type eq "Group"}).
		 */
		private @Nullable String parseAndTerm() {
			String matchedValue = null;
			boolean hasValuePredicate = false;
			boolean unsatisfiable = false;

			while (true) {
				skipWhitespace();
				if (isAtEnd()) {
					throw ScimException.invalidPath("Incomplete members filter path: '" + this.rawPath + "'.");
				}
				String attr = readIdent().toLowerCase(Locale.ROOT);
				if (!"value".equals(attr) && !"type".equals(attr)) {
					throw ScimException.invalidPath(
							"Unsupported attribute '" + attr + "' in members filter path: '" + this.rawPath + "'.");
				}
				skipWhitespace();
				String op = readIdent();
				if (!"eq".equalsIgnoreCase(op)) {
					throw ScimException.invalidPath(
							"Unsupported operator '" + op + "' in members filter path: '" + this.rawPath + "'.");
				}
				skipWhitespace();
				String literal = readQuotedString();

				if ("value".equals(attr)) {
					String trimmed = literal.trim();
					if (trimmed.isEmpty()) {
						throw ScimException.invalidPath(
								"Member value must not be blank in patch path: '" + this.rawPath + "'.");
					}
					if (hasValuePredicate && !trimmed.equals(matchedValue)) {
						unsatisfiable = true;
					}
					hasValuePredicate = true;
					matchedValue = trimmed;
				}
				else {
					if (!"user".equalsIgnoreCase(literal.trim())) {
						unsatisfiable = true;
					}
				}

				int savedPos = this.pos;
				skipWhitespace();
				if (isAtEnd()) {
					break;
				}
				String nextWord = peekIdent();
				if ("and".equalsIgnoreCase(nextWord)) {
					readIdent();
					continue;
				}
				this.pos = savedPos;
				break;
			}

			if (!hasValuePredicate) {
				throw ScimException.invalidPath(
						"Members filter path must specify a 'value eq \"...\"' predicate: '" + this.rawPath + "'.");
			}
			return unsatisfiable ? null : matchedValue;
		}

		private String peekIdent() {
			int saved = this.pos;
			String ident = readIdentOrEmpty();
			this.pos = saved;
			return ident;
		}

		private String readIdent() {
			String ident = readIdentOrEmpty();
			if (ident.isEmpty()) {
				throw ScimException.invalidPath("Malformed members filter path: '" + this.rawPath + "'.");
			}
			return ident;
		}

		private String readIdentOrEmpty() {
			int start = this.pos;
			while (this.pos < this.input.length()) {
				char c = this.input.charAt(this.pos);
				if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
					this.pos++;
				}
				else {
					break;
				}
			}
			return this.input.substring(start, this.pos);
		}

		private String readQuotedString() {
			if (isAtEnd()) {
				throw ScimException.invalidPath("Expected quoted value in members filter path: '" + this.rawPath + "'.");
			}
			char quote = this.input.charAt(this.pos);
			if (quote != '"' && quote != '\'') {
				throw ScimException.invalidPath("Expected quoted value in members filter path: '" + this.rawPath + "'.");
			}
			this.pos++;
			StringBuilder sb = new StringBuilder();
			boolean closed = false;
			while (this.pos < this.input.length()) {
				char ch = this.input.charAt(this.pos++);
				if (ch == quote) {
					closed = true;
					break;
				}
				if (ch == '\\') {
					if (this.pos >= this.input.length()) {
						throw ScimException.invalidPath("Unterminated escape in members filter path: '" + this.rawPath + "'.");
					}
					char esc = this.input.charAt(this.pos++);
					if (esc == '"' || esc == '\'' || esc == '\\' || esc == '/') {
						sb.append(esc);
					}
					else {
						throw ScimException.invalidPath(
								"Unsupported escape '\\" + esc + "' in members filter path: '" + this.rawPath + "'.");
					}
				}
				else if (ch < 0x20 || ch == 0x7F) {
					throw ScimException.invalidPath(
							"Control characters are not allowed in members filter path: '" + this.rawPath + "'.");
				}
				else {
					sb.append(ch);
				}
			}
			if (!closed) {
				throw ScimException.invalidPath("Unterminated quoted string in members filter path: '" + this.rawPath + "'.");
			}
			return sb.toString();
		}

	}

	private static boolean isImmutablePath(String lower) {
		return lower.equals("id") || lower.equals("meta") || lower.startsWith("meta.");
	}

	private static String stripCoreGroupUrnPrefix(String rawPath) {
		String lower = rawPath.toLowerCase(Locale.ROOT);
		if (lower.startsWith(CORE_GROUP_URN_PREFIX)) {
			return rawPath.substring(CORE_GROUP_URN_PREFIX.length());
		}
		return rawPath;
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
		String trimmed = node.asString().trim();
		return trimmed.isEmpty() ? null : trimmed;
	}

	private enum PatchOp {
		ADD,
		REPLACE,
		REMOVE
	}

}
