package com.yigitucun.warden.scim.domain;

import org.jspecify.annotations.Nullable;

public class ScimException extends RuntimeException {

	private final int httpStatus;
	private final @Nullable ScimErrorType scimType;

	public ScimException(int httpStatus, @Nullable ScimErrorType scimType, String detail) {
		super(detail);
		this.httpStatus = httpStatus;
		this.scimType = scimType;
	}

	public ScimException(int httpStatus, @Nullable ScimErrorType scimType, String detail, Throwable cause) {
		super(detail, cause);
		this.httpStatus = httpStatus;
		this.scimType = scimType;
	}

	public int httpStatus() {
		return this.httpStatus;
	}

	public @Nullable ScimErrorType scimType() {
		return this.scimType;
	}

	public String detail() {
		return getMessage();
	}

	public static ScimException invalidFilter(String detail) {
		return new ScimException(400, ScimErrorType.INVALID_FILTER, detail);
	}

	public static ScimException invalidSyntax(String detail) {
		return new ScimException(400, ScimErrorType.INVALID_SYNTAX, detail);
	}

	public static ScimException invalidValue(String detail) {
		return new ScimException(400, ScimErrorType.INVALID_VALUE, detail);
	}

	public static ScimException invalidPath(String detail) {
		return new ScimException(400, ScimErrorType.INVALID_PATH, detail);
	}

	public static ScimException mutability(String detail) {
		return new ScimException(400, ScimErrorType.MUTABILITY, detail);
	}

	public static ScimException noTarget(String detail) {
		return new ScimException(400, ScimErrorType.NO_TARGET, detail);
	}

	public static ScimException unauthorized(String detail) {
		return new ScimException(401, null, detail);
	}

	/**
	 * RFC 7644 Section 3.12 HTTP 403 Forbidden: the operation is not permitted based on the
	 * supplied authorization (for example, an organization-scoped SCIM token attempting to
	 * mutate global identity attributes of a multi-org/shared user or shared group).
	 */
	public static ScimException forbidden(String detail) {
		return new ScimException(403, null, detail);
	}

	public static ScimException notFound(String detail) {
		return new ScimException(404, null, detail);
	}

	public static ScimException uniqueness(String detail) {
		return new ScimException(409, ScimErrorType.UNIQUENESS, detail);
	}

}
