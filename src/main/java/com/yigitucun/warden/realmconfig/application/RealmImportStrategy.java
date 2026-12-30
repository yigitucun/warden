package com.yigitucun.warden.realmconfig.application;

import java.util.Locale;

public enum RealmImportStrategy {

	CREATE_ONLY,
	SKIP_EXISTING,
	UPSERT;

	public static RealmImportStrategy parse(String value) {
		if (value == null || value.isBlank()) {
			return SKIP_EXISTING;
		}
		String normalized = value.trim().toUpperCase(Locale.ROOT).replace('-', '_');
		return switch (normalized) {
			case "CREATE_ONLY" -> CREATE_ONLY;
			case "SKIP_EXISTING" -> SKIP_EXISTING;
			case "UPSERT" -> UPSERT;
			default -> throw new RealmConfigException("Unsupported import strategy: " + value);
		};
	}

}
