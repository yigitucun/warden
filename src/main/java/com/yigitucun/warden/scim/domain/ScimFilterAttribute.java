package com.yigitucun.warden.scim.domain;

/**
 * Explicit allowlist of SCIM User and Group attributes permitted in RFC 7644 {@code filter} queries.
 */
public enum ScimFilterAttribute {

	USER_NAME(false),
	EXTERNAL_ID(false),
	EMAIL_VALUE(false),
	ACTIVE(true),
	GIVEN_NAME(false),
	FAMILY_NAME(false),
	DISPLAY_NAME(false),
	ID(false),
	MEMBER_VALUE(false);

	private final boolean booleanAttribute;

	ScimFilterAttribute(boolean booleanAttribute) {
		this.booleanAttribute = booleanAttribute;
	}

	public boolean isBooleanAttribute() {
		return this.booleanAttribute;
	}

}
