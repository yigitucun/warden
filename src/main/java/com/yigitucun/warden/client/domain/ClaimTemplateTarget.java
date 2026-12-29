package com.yigitucun.warden.client.domain;

import java.util.Locale;

public enum ClaimTemplateTarget {
	ACCESS_TOKEN,
	ID_TOKEN,
	BOTH;

	public boolean appliesToAccessToken() {
		return this == ACCESS_TOKEN || this == BOTH;
	}

	public boolean appliesToIdToken() {
		return this == ID_TOKEN || this == BOTH;
	}

	public boolean overlaps(ClaimTemplateTarget other) {
		if (other == null) {
			return false;
		}
		return (this.appliesToAccessToken() && other.appliesToAccessToken())
				|| (this.appliesToIdToken() && other.appliesToIdToken());
	}

	public static ClaimTemplateTarget parse(String raw) {
		if (raw == null || raw.isBlank()) {
			return ACCESS_TOKEN;
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT);
		try {
			return ClaimTemplateTarget.valueOf(normalized);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException("Unsupported claim template target: " + raw, ex);
		}
	}

}
