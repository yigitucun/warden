package com.yigitucun.warden.userimport.application;

import java.util.List;

import org.jspecify.annotations.Nullable;

/**
 * Parsed raw user import row prior to realm-scoped validation.
 * Sensitive fields ({@code passwordHash}, {@code privateMetadataJson}) are redacted in {@link #toString()}.
 */
public record BulkUserImportRow(
		int rowNumber,
		@Nullable String username,
		@Nullable String email,
		@Nullable Boolean emailVerified,
		@Nullable String firstName,
		@Nullable String lastName,
		@Nullable Boolean enabled,
		@Nullable String passwordHash,
		@Nullable List<String> roles,
		@Nullable List<String> groups,
		@Nullable String publicMetadataJson,
		@Nullable String privateMetadataJson,
		@Nullable String parseErrorField,
		@Nullable String parseErrorMessage
) {

	public BulkUserImportRow {
		roles = roles != null ? List.copyOf(roles) : null;
		groups = groups != null ? List.copyOf(groups) : null;
	}

	@Override
	public String toString() {
		return "BulkUserImportRow[rowNumber=" + rowNumber
				+ ", username=" + username
				+ ", email=" + email
				+ ", emailVerified=" + emailVerified
				+ ", enabled=" + enabled
				+ ", passwordHash=" + (passwordHash != null ? "[REDACTED]" : "null")
				+ ", roles=" + roles
				+ ", groups=" + groups
				+ ", privateMetadata=" + (privateMetadataJson != null ? "[REDACTED]" : "null")
				+ "]";
	}

}
