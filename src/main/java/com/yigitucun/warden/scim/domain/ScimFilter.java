package com.yigitucun.warden.scim.domain;

import org.jspecify.annotations.Nullable;

/**
 * Safe, strongly-typed AST representing a parsed RFC 7644 SCIM filter expression.
 */
public sealed interface ScimFilter
		permits ScimFilter.Comparison, ScimFilter.Presence, ScimFilter.Logical, ScimFilter.Not, ScimFilter.Constant {

	enum LogicalOperator {
		AND,
		OR
	}

	record Comparison(
			ScimFilterAttribute attribute,
			ScimFilterOperator operator,
			@Nullable String stringValue,
			@Nullable Boolean booleanValue
	) implements ScimFilter {
	}

	record Presence(ScimFilterAttribute attribute) implements ScimFilter {
	}

	record Logical(LogicalOperator operator, ScimFilter left, ScimFilter right) implements ScimFilter {
	}

	record Not(ScimFilter inner) implements ScimFilter {
	}

	record Constant(boolean matches) implements ScimFilter {
	}

}
