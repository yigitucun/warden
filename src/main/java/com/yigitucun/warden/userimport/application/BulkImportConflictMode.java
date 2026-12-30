package com.yigitucun.warden.userimport.application;

import java.util.Locale;

public enum BulkImportConflictMode {
	SKIP,
	FAIL,
	UPSERT;

	public static BulkImportConflictMode parse(String value) {
		if (value == null || value.isBlank()) {
			return SKIP;
		}
		return switch (value.trim().toUpperCase(Locale.ROOT)) {
			case "SKIP" -> SKIP;
			case "FAIL" -> FAIL;
			case "UPSERT" -> UPSERT;
			default -> throw new BulkUserImportValidationException(
					"Unsupported conflictMode; expected SKIP, FAIL, or UPSERT");
		};
	}

}
