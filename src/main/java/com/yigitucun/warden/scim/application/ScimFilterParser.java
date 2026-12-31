package com.yigitucun.warden.scim.application;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.scim.domain.ScimException;
import com.yigitucun.warden.scim.domain.ScimFilter;
import com.yigitucun.warden.scim.domain.ScimFilterAttribute;
import com.yigitucun.warden.scim.domain.ScimFilterOperator;
import org.jspecify.annotations.Nullable;

/**
 * Pure-Java recursive-descent RFC 7644 SCIM filter parser for {@code /Users} and {@code /Groups}.
 * Produces a strictly allowlisted {@link ScimFilter} AST with zero reflection and zero SQL string interpolation.
 */
public final class ScimFilterParser {

	static final int MAX_FILTER_LENGTH = 2048;
	static final int MAX_NESTING_DEPTH = 16;
	static final int MAX_TOKENS = 128;

	private static final String CORE_USER_URN_PREFIX = ScimConstants.SCHEMA_CORE_USER.toLowerCase(Locale.ROOT) + ":";
	private static final String CORE_GROUP_URN_PREFIX = ScimConstants.SCHEMA_CORE_GROUP.toLowerCase(Locale.ROOT) + ":";

	private enum ResourceKind {
		USER,
		GROUP
	}

	private ScimFilterParser() {
	}

	public static @Nullable ScimFilter parse(@Nullable String rawFilter) {
		return parse(rawFilter, ResourceKind.USER);
	}

	public static @Nullable ScimFilter parseGroupFilter(@Nullable String rawFilter) {
		return parse(rawFilter, ResourceKind.GROUP);
	}

	private static @Nullable ScimFilter parse(@Nullable String rawFilter, ResourceKind resourceKind) {
		if (rawFilter == null || rawFilter.isBlank()) {
			return null;
		}
		String trimmed = rawFilter.trim();
		if (trimmed.length() > MAX_FILTER_LENGTH) {
			throw ScimException.invalidFilter("SCIM filter exceeds maximum length of " + MAX_FILTER_LENGTH + " characters.");
		}
		List<Token> tokens = tokenize(trimmed);
		Parser parser = new Parser(tokens, resourceKind);
		ScimFilter result = parser.parseOr(0);
		if (parser.peek().type() != TokenType.EOF) {
			throw ScimException.invalidFilter("Unexpected trailing token in SCIM filter: '" + parser.peek().text() + "'.");
		}
		return result;
	}

	private enum TokenType {
		IDENT,
		STRING,
		LPAREN,
		RPAREN,
		LBRACKET,
		RBRACKET,
		EOF
	}

	private record Token(TokenType type, String text) {
	}

	private static List<Token> tokenize(String input) {
		List<Token> tokens = new ArrayList<>();
		int i = 0;
		int len = input.length();
		while (i < len) {
			char c = input.charAt(i);
			if (Character.isWhitespace(c)) {
				i++;
				continue;
			}
			if (tokens.size() >= MAX_TOKENS) {
				throw ScimException.invalidFilter("SCIM filter exceeds maximum complexity.");
			}
			switch (c) {
				case '(' -> {
					tokens.add(new Token(TokenType.LPAREN, "("));
					i++;
				}
				case ')' -> {
					tokens.add(new Token(TokenType.RPAREN, ")"));
					i++;
				}
				case '[' -> {
					tokens.add(new Token(TokenType.LBRACKET, "["));
					i++;
				}
				case ']' -> {
					tokens.add(new Token(TokenType.RBRACKET, "]"));
					i++;
				}
				case '"' -> {
					StringBuilder sb = new StringBuilder();
					i++; // skip opening quote
					boolean closed = false;
					while (i < len) {
						char ch = input.charAt(i++);
						if (ch == '"') {
							closed = true;
							break;
						}
						if (ch == '\\') {
							if (i >= len) {
								throw ScimException.invalidFilter("Unterminated escape sequence in SCIM filter string.");
							}
							char esc = input.charAt(i++);
							switch (esc) {
								case '"' -> sb.append('"');
								case '\\' -> sb.append('\\');
								case '/' -> sb.append('/');
								case 'b' -> sb.append('\b');
								case 'f' -> sb.append('\f');
								case 'n' -> sb.append('\n');
								case 'r' -> sb.append('\r');
								case 't' -> sb.append('\t');
								case 'u' -> {
									if (i + 4 > len) {
										throw ScimException.invalidFilter("Invalid unicode escape in SCIM filter string.");
									}
									String hex = input.substring(i, i + 4);
									try {
										sb.append((char) Integer.parseInt(hex, 16));
									}
									catch (NumberFormatException ex) {
										throw ScimException.invalidFilter("Invalid unicode escape '\\u" + hex + "' in SCIM filter.");
									}
									i += 4;
								}
								default -> throw ScimException.invalidFilter("Unsupported escape '\\" + esc + "' in SCIM filter.");
							}
						}
						else if (ch < 0x20) {
							throw ScimException.invalidFilter("Control characters are not allowed inside SCIM filter string literals.");
						}
						else {
							sb.append(ch);
						}
					}
					if (!closed) {
						throw ScimException.invalidFilter("Unterminated string literal in SCIM filter.");
					}
					tokens.add(new Token(TokenType.STRING, sb.toString()));
				}
				default -> {
					if (!isIdentStart(c)) {
						throw ScimException.invalidFilter("Invalid character '" + c + "' in SCIM filter.");
					}
					int start = i;
					i++;
					while (i < len && isIdentPart(input.charAt(i))) {
						i++;
					}
					tokens.add(new Token(TokenType.IDENT, input.substring(start, i)));
				}
			}
		}
		tokens.add(new Token(TokenType.EOF, ""));
		return tokens;
	}

	private static boolean isIdentStart(char c) {
		return (c >= 'a' && c <= 'z')
				|| (c >= 'A' && c <= 'Z')
				|| c == '_'
				|| c == '.';
	}

	private static boolean isIdentPart(char c) {
		return (c >= 'a' && c <= 'z')
				|| (c >= 'A' && c <= 'Z')
				|| (c >= '0' && c <= '9')
				|| c == '_'
				|| c == '-'
				|| c == '.'
				|| c == ':';
	}

	private static final class Parser {

		private final List<Token> tokens;
		private final ResourceKind resourceKind;
		private int pos = 0;

		private Parser(List<Token> tokens, ResourceKind resourceKind) {
			this.tokens = tokens;
			this.resourceKind = resourceKind;
		}

		private Token peek() {
			return this.tokens.get(this.pos);
		}

		private Token consume() {
			return this.tokens.get(this.pos++);
		}

		private boolean matchesKeyword(String keyword) {
			Token next = peek();
			return next.type() == TokenType.IDENT && next.text().equalsIgnoreCase(keyword);
		}

		private ScimFilter parseOr(int depth) {
			checkDepth(depth);
			ScimFilter left = parseAnd(depth);
			while (matchesKeyword("or")) {
				consume();
				ScimFilter right = parseAnd(depth);
				left = new ScimFilter.Logical(ScimFilter.LogicalOperator.OR, left, right);
			}
			return left;
		}

		private ScimFilter parseAnd(int depth) {
			checkDepth(depth);
			ScimFilter left = parseNot(depth);
			while (matchesKeyword("and")) {
				consume();
				ScimFilter right = parseNot(depth);
				left = new ScimFilter.Logical(ScimFilter.LogicalOperator.AND, left, right);
			}
			return left;
		}

		private ScimFilter parseNot(int depth) {
			checkDepth(depth);
			if (matchesKeyword("not")) {
				consume();
				if (peek().type() != TokenType.LPAREN) {
					throw ScimException.invalidFilter("Expected '(' after 'not' operator in SCIM filter.");
				}
				consume();
				ScimFilter inner = parseOr(depth + 1);
				expect(TokenType.RPAREN, "Expected ')' after 'not (...)' expression in SCIM filter.");
				return new ScimFilter.Not(inner);
			}
			return parsePrimary(depth);
		}

		private ScimFilter parsePrimary(int depth) {
			checkDepth(depth);
			Token token = peek();
			if (token.type() == TokenType.LPAREN) {
				consume();
				ScimFilter inner = parseOr(depth + 1);
				expect(TokenType.RPAREN, "Expected closing ')' in SCIM filter.");
				return inner;
			}
			return parseAttributeExpression(depth);
		}

		private ScimFilter parseAttributeExpression(int depth) {
			Token attrToken = expect(TokenType.IDENT, "Expected attribute name in SCIM filter.");
			String rawAttr = stripCoreUrnPrefix(attrToken.text(), this.resourceKind);
			String normalizedAttr = rawAttr.toLowerCase(Locale.ROOT);

			if (peek().type() == TokenType.LBRACKET) {
				if (this.resourceKind == ResourceKind.USER) {
					if (!"emails".equals(normalizedAttr)) {
						throw ScimException.invalidFilter(
								"Value path filter is only supported on 'emails', got: '" + attrToken.text() + "'.");
					}
					return parseEmailsValuePath(depth);
				}
				if (!"members".equals(normalizedAttr)) {
					throw ScimException.invalidFilter(
							"Value path filter is only supported on 'members', got: '" + attrToken.text() + "'.");
				}
				return parseMembersValuePath(depth);
			}

			ScimFilterAttribute attribute = resolveAttribute(normalizedAttr, attrToken.text(), this.resourceKind);
			return parseOperatorAndValue(attribute);
		}

		private ScimFilter parseMembersValuePath(int depth) {
			checkDepth(depth + 1);
			consume(); // '['
			BracketEval bracketEval = parseMemberBracketOr(depth + 1);
			expect(TokenType.RBRACKET, "Expected closing ']' in members value path filter.");

			// Case 1: members[type eq "User"].value eq "<userId>" (or .value pr)
			if (peek().type() == TokenType.IDENT && peek().text().startsWith(".")) {
				String subAttr = consume().text().toLowerCase(Locale.ROOT);
				if (!".value".equals(subAttr)) {
					throw ScimException.invalidFilter("Unsupported members sub-attribute '" + subAttr + "' in SCIM filter.");
				}
				ScimFilter valueExpr = parseOperatorAndValue(ScimFilterAttribute.MEMBER_VALUE);
				if (bracketEval.alwaysFalse()) {
					return new ScimFilter.Constant(false);
				}
				if (bracketEval.filter() == null) {
					return valueExpr;
				}
				return new ScimFilter.Logical(ScimFilter.LogicalOperator.AND, bracketEval.filter(), valueExpr);
			}

			// Case 2: members[value eq "<userId>"] (without trailing .value)
			if (bracketEval.alwaysFalse()) {
				return new ScimFilter.Constant(false);
			}
			return bracketEval.filter() != null
					? bracketEval.filter()
					: new ScimFilter.Presence(ScimFilterAttribute.MEMBER_VALUE);
		}

		private BracketEval parseMemberBracketOr(int depth) {
			checkDepth(depth);
			BracketEval left = parseMemberBracketAnd(depth);
			while (matchesKeyword("or")) {
				consume();
				BracketEval right = parseMemberBracketAnd(depth);
				left = combineBracketOr(left, right);
			}
			return left;
		}

		private BracketEval parseMemberBracketAnd(int depth) {
			checkDepth(depth);
			BracketEval left = parseMemberBracketPrimary(depth);
			while (matchesKeyword("and")) {
				consume();
				BracketEval right = parseMemberBracketPrimary(depth);
				left = combineBracketAnd(left, right);
			}
			return left;
		}

		private BracketEval parseMemberBracketPrimary(int depth) {
			checkDepth(depth);
			if (peek().type() == TokenType.LPAREN) {
				consume();
				BracketEval inner = parseMemberBracketOr(depth + 1);
				expect(TokenType.RPAREN, "Expected ')' inside members value path filter.");
				return inner;
			}
			Token subAttrToken = expect(TokenType.IDENT, "Expected sub-attribute inside members[...] filter.");
			String subAttr = subAttrToken.text().toLowerCase(Locale.ROOT);
			return switch (subAttr) {
				case "type" -> {
					ScimFilterOperator op = parseOperator();
					if (op == ScimFilterOperator.PR) {
						yield BracketEval.ALWAYS_TRUE;
					}
					String val = expectStringValue("type");
					boolean matches = switch (op) {
						case EQ -> "user".equalsIgnoreCase(val);
						case CO -> "user".contains(val.toLowerCase(Locale.ROOT));
						case SW -> "user".startsWith(val.toLowerCase(Locale.ROOT));
						case PR -> true;
					};
					yield matches ? BracketEval.ALWAYS_TRUE : BracketEval.ALWAYS_FALSE;
				}
				case "value" -> BracketEval.ofFilter(parseOperatorAndValue(ScimFilterAttribute.MEMBER_VALUE));
				default -> throw ScimException.invalidFilter(
						"Unsupported members sub-attribute '" + subAttrToken.text() + "' inside value path filter.");
			};
		}

		private ScimFilter parseEmailsValuePath(int depth) {
			checkDepth(depth + 1);
			consume(); // '['
			BracketEval bracketEval = parseEmailBracketOr(depth + 1);
			expect(TokenType.RBRACKET, "Expected closing ']' in emails value path filter.");

			// Case 1: emails[type eq "work"].value eq "alice@acme.com" (or .value pr)
			if (peek().type() == TokenType.IDENT && peek().text().startsWith(".")) {
				String subAttr = consume().text().toLowerCase(Locale.ROOT);
				if (!".value".equals(subAttr)) {
					throw ScimException.invalidFilter("Unsupported emails sub-attribute '" + subAttr + "' in SCIM filter.");
				}
				ScimFilter valueExpr = parseOperatorAndValue(ScimFilterAttribute.EMAIL_VALUE);
				if (bracketEval.alwaysFalse()) {
					return new ScimFilter.Constant(false);
				}
				if (bracketEval.filter() == null) {
					return valueExpr;
				}
				return new ScimFilter.Logical(ScimFilter.LogicalOperator.AND, bracketEval.filter(), valueExpr);
			}

			// Case 2: emails[type eq "work" and value eq "alice@acme.com"] (without trailing .value)
			if (bracketEval.alwaysFalse()) {
				return new ScimFilter.Constant(false);
			}
			return bracketEval.filter() != null
					? bracketEval.filter()
					: new ScimFilter.Presence(ScimFilterAttribute.EMAIL_VALUE);
		}

		private BracketEval parseEmailBracketOr(int depth) {
			checkDepth(depth);
			BracketEval left = parseEmailBracketAnd(depth);
			while (matchesKeyword("or")) {
				consume();
				BracketEval right = parseEmailBracketAnd(depth);
				left = combineBracketOr(left, right);
			}
			return left;
		}

		private BracketEval parseEmailBracketAnd(int depth) {
			checkDepth(depth);
			BracketEval left = parseEmailBracketPrimary(depth);
			while (matchesKeyword("and")) {
				consume();
				BracketEval right = parseEmailBracketPrimary(depth);
				left = combineBracketAnd(left, right);
			}
			return left;
		}

		private BracketEval parseEmailBracketPrimary(int depth) {
			checkDepth(depth);
			if (peek().type() == TokenType.LPAREN) {
				consume();
				BracketEval inner = parseEmailBracketOr(depth + 1);
				expect(TokenType.RPAREN, "Expected ')' inside emails value path filter.");
				return inner;
			}
			Token subAttrToken = expect(TokenType.IDENT, "Expected sub-attribute inside emails[...] filter.");
			String subAttr = subAttrToken.text().toLowerCase(Locale.ROOT);
			return switch (subAttr) {
				case "type" -> {
					ScimFilterOperator op = parseOperator();
					if (op == ScimFilterOperator.PR) {
						yield BracketEval.ALWAYS_TRUE;
					}
					String val = expectStringValue("type");
					boolean matches = switch (op) {
						case EQ -> "work".equalsIgnoreCase(val);
						case CO -> "work".contains(val.toLowerCase(Locale.ROOT));
						case SW -> "work".startsWith(val.toLowerCase(Locale.ROOT));
						case PR -> true;
					};
					yield matches ? BracketEval.ALWAYS_TRUE : BracketEval.ALWAYS_FALSE;
				}
				case "primary" -> {
					ScimFilterOperator op = parseOperator();
					if (op == ScimFilterOperator.PR) {
						yield BracketEval.ALWAYS_TRUE;
					}
					if (op != ScimFilterOperator.EQ) {
						throw ScimException.invalidFilter("Operator '" + op + "' is not supported for 'emails.primary'.");
					}
					boolean val = expectBooleanValue("primary");
					yield val ? BracketEval.ALWAYS_TRUE : BracketEval.ALWAYS_FALSE;
				}
				case "value" -> BracketEval.ofFilter(parseOperatorAndValue(ScimFilterAttribute.EMAIL_VALUE));
				default -> throw ScimException.invalidFilter(
						"Unsupported emails sub-attribute '" + subAttrToken.text() + "' inside value path filter.");
			};
		}

		private ScimFilter parseOperatorAndValue(ScimFilterAttribute attribute) {
			ScimFilterOperator operator = parseOperator();
			if (operator == ScimFilterOperator.PR) {
				return new ScimFilter.Presence(attribute);
			}
			if (attribute.isBooleanAttribute()) {
				if (operator != ScimFilterOperator.EQ) {
					throw ScimException.invalidFilter(
							"Operator '" + operator.name().toLowerCase(Locale.ROOT)
									+ "' is not supported for boolean attribute 'active'.");
				}
				boolean boolVal = expectBooleanValue("active");
				return new ScimFilter.Comparison(attribute, operator, null, boolVal);
			}
			String strVal = expectStringValue(attribute.name());
			return new ScimFilter.Comparison(attribute, operator, strVal, null);
		}

		private ScimFilterOperator parseOperator() {
			Token opToken = expect(TokenType.IDENT, "Expected filter operator (eq, co, sw, pr) in SCIM filter.");
			return switch (opToken.text().toLowerCase(Locale.ROOT)) {
				case "eq" -> ScimFilterOperator.EQ;
				case "co" -> ScimFilterOperator.CO;
				case "sw" -> ScimFilterOperator.SW;
				case "pr" -> ScimFilterOperator.PR;
				default -> throw ScimException.invalidFilter(
						"Unsupported SCIM filter operator: '" + opToken.text() + "'. Supported operators: eq, co, sw, pr.");
			};
		}

		private String expectStringValue(String attributeLabel) {
			Token valueToken = peek();
			if (valueToken.type() != TokenType.STRING) {
				throw ScimException.invalidFilter(
						"Expected quoted string value for '" + attributeLabel + "' in SCIM filter.");
			}
			consume();
			return valueToken.text();
		}

		private boolean expectBooleanValue(String attributeLabel) {
			Token valueToken = peek();
			if (valueToken.type() == TokenType.IDENT || valueToken.type() == TokenType.STRING) {
				String lower = valueToken.text().toLowerCase(Locale.ROOT);
				if ("true".equals(lower)) {
					consume();
					return true;
				}
				if ("false".equals(lower)) {
					consume();
					return false;
				}
			}
			throw ScimException.invalidFilter(
					"Expected boolean value (true/false) for '" + attributeLabel + "' in SCIM filter.");
		}

		private Token expect(TokenType expected, String errorMessage) {
			Token next = peek();
			if (next.type() != expected) {
				throw ScimException.invalidFilter(errorMessage);
			}
			return consume();
		}

		private static void checkDepth(int depth) {
			if (depth > MAX_NESTING_DEPTH) {
				throw ScimException.invalidFilter("SCIM filter exceeds maximum nesting depth.");
			}
		}

	}

	private record BracketEval(boolean alwaysTrue, boolean alwaysFalse, @Nullable ScimFilter filter) {

		private static final BracketEval ALWAYS_TRUE = new BracketEval(true, false, null);
		private static final BracketEval ALWAYS_FALSE = new BracketEval(false, true, null);

		private static BracketEval ofFilter(ScimFilter filter) {
			return new BracketEval(false, false, filter);
		}

	}

	private static BracketEval combineBracketAnd(BracketEval left, BracketEval right) {
		if (left.alwaysFalse() || right.alwaysFalse()) {
			return BracketEval.ALWAYS_FALSE;
		}
		if (left.alwaysTrue()) {
			return right;
		}
		if (right.alwaysTrue()) {
			return left;
		}
		return BracketEval.ofFilter(new ScimFilter.Logical(
				ScimFilter.LogicalOperator.AND, left.filter(), right.filter()));
	}

	private static BracketEval combineBracketOr(BracketEval left, BracketEval right) {
		if (left.alwaysTrue() || right.alwaysTrue()) {
			return BracketEval.ALWAYS_TRUE;
		}
		if (left.alwaysFalse()) {
			return right;
		}
		if (right.alwaysFalse()) {
			return left;
		}
		return BracketEval.ofFilter(new ScimFilter.Logical(
				ScimFilter.LogicalOperator.OR, left.filter(), right.filter()));
	}

	private static String stripCoreUrnPrefix(String rawPath, ResourceKind resourceKind) {
		String prefix = resourceKind == ResourceKind.GROUP ? CORE_GROUP_URN_PREFIX : CORE_USER_URN_PREFIX;
		String lower = rawPath.toLowerCase(Locale.ROOT);
		if (lower.startsWith(prefix)) {
			return rawPath.substring(prefix.length());
		}
		return rawPath;
	}

	private static ScimFilterAttribute resolveAttribute(
			String normalizedAttr,
			String rawAttr,
			ResourceKind resourceKind
	) {
		if (resourceKind == ResourceKind.GROUP) {
			return switch (normalizedAttr) {
				case "displayname" -> ScimFilterAttribute.DISPLAY_NAME;
				case "externalid" -> ScimFilterAttribute.EXTERNAL_ID;
				case "id" -> ScimFilterAttribute.ID;
				case "members.value", "members" -> ScimFilterAttribute.MEMBER_VALUE;
				default -> throw ScimException.invalidFilter(
						"Unsupported SCIM Group filter attribute: '" + rawAttr + "'.");
			};
		}
		return switch (normalizedAttr) {
			case "username" -> ScimFilterAttribute.USER_NAME;
			case "externalid" -> ScimFilterAttribute.EXTERNAL_ID;
			case "emails.value", "emails" -> ScimFilterAttribute.EMAIL_VALUE;
			case "active" -> ScimFilterAttribute.ACTIVE;
			case "name.givenname" -> ScimFilterAttribute.GIVEN_NAME;
			case "name.familyname" -> ScimFilterAttribute.FAMILY_NAME;
			case "displayname" -> ScimFilterAttribute.DISPLAY_NAME;
			case "id" -> ScimFilterAttribute.ID;
			default -> throw ScimException.invalidFilter(
					"Unsupported SCIM filter attribute: '" + rawAttr + "'.");
		};
	}

}
