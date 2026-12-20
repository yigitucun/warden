package com.yigitucun.warden.audit.application;

import java.util.Locale;

public enum ActivityRange {

	DAYS_7("7d", 7),
	DAYS_30("30d", 30),
	DAYS_90("90d", 90);

	private final String paramValue;
	private final int days;

	ActivityRange(String paramValue, int days) {
		this.paramValue = paramValue;
		this.days = days;
	}

	public String paramValue() {
		return this.paramValue;
	}

	public int days() {
		return this.days;
	}

	public static ActivityRange parse(String raw) {
		if (raw == null || raw.isBlank()) {
			return DAYS_30;
		}
		String normalized = raw.trim().toLowerCase(Locale.ROOT);
		for (ActivityRange range : values()) {
			if (range.paramValue.equals(normalized)) {
				return range;
			}
		}
		return DAYS_30;
	}

}
