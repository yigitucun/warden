package com.yigitucun.warden.userimport.application;

import org.jspecify.annotations.Nullable;

public record BulkUserImportError(
		int rowNumber,
		@Nullable String identifier,
		String field,
		String message
) {
}
