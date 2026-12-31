package com.yigitucun.warden.scim.domain;

/**
 * RFC 7644 Section 3.12 SCIM detail error keywords ({@code scimType}).
 */
public enum ScimErrorType {

	INVALID_FILTER("invalidFilter"),
	UNIQUENESS("uniqueness"),
	INVALID_SYNTAX("invalidSyntax"),
	INVALID_VALUE("invalidValue"),
	MUTABILITY("mutability"),
	NO_TARGET("noTarget"),
	INVALID_PATH("invalidPath"),
	TOO_MANY("tooMany");

	private final String wireValue;

	ScimErrorType(String wireValue) {
		this.wireValue = wireValue;
	}

	public String wireValue() {
		return this.wireValue;
	}

}
