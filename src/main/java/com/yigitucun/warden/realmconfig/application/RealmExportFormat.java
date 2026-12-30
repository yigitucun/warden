package com.yigitucun.warden.realmconfig.application;

import java.util.Locale;

public enum RealmExportFormat {

	JSON("json", "application/json;charset=UTF-8", ".json"),
	YAML("yaml", "application/yaml;charset=UTF-8", ".yaml");

	private final String key;
	private final String contentType;
	private final String fileExtension;

	RealmExportFormat(String key, String contentType, String fileExtension) {
		this.key = key;
		this.contentType = contentType;
		this.fileExtension = fileExtension;
	}

	public String key() {
		return this.key;
	}

	public String contentType() {
		return this.contentType;
	}

	public String fileExtension() {
		return this.fileExtension;
	}

	public static RealmExportFormat parse(String value) {
		if (value == null || value.isBlank()) {
			return JSON;
		}
		String normalized = value.trim().toLowerCase(Locale.ROOT);
		return switch (normalized) {
			case "json" -> JSON;
			case "yaml", "yml" -> YAML;
			default -> throw new RealmConfigException("Unsupported export/import format: " + value);
		};
	}

	public static RealmExportFormat fromFilename(String filename) {
		if (filename == null || filename.isBlank()) {
			throw new RealmConfigException("Configuration file name is required");
		}
		String lower = filename.trim().toLowerCase(Locale.ROOT);
		if (lower.endsWith(".json")) {
			return JSON;
		}
		if (lower.endsWith(".yaml") || lower.endsWith(".yml")) {
			return YAML;
		}
		throw new RealmConfigException("Unsupported file extension. Allowed extensions: .json, .yaml, .yml");
	}

}
