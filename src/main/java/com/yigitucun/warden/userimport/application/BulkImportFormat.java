package com.yigitucun.warden.userimport.application;

import java.util.Locale;

public enum BulkImportFormat {
	JSON,
	CSV;

	public static BulkImportFormat parse(String value) {
		if (value == null || value.isBlank()) {
			throw new BulkUserImportValidationException("Import format must be JSON or CSV");
		}
		return switch (value.trim().toUpperCase(Locale.ROOT)) {
			case "JSON" -> JSON;
			case "CSV" -> CSV;
			default -> throw new BulkUserImportValidationException("Unsupported import format; expected JSON or CSV");
		};
	}

}
