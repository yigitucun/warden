package com.yigitucun.warden.attackprotection.domain;

public enum HibpFlow {
	SIGNUP("signup"),
	PASSWORD_RESET("password_reset"),
	PASSWORD_CHANGE("password_change");

	private final String connectionKey;

	HibpFlow(String connectionKey) {
		this.connectionKey = connectionKey;
	}

	public String connectionKey() {
		return this.connectionKey;
	}

	public static HibpFlow fromConnectionKey(String connectionKey) {
		if (connectionKey == null || connectionKey.isBlank()) {
			return null;
		}
		String trimmed = connectionKey.trim();
		for (HibpFlow flow : values()) {
			if (flow.connectionKey.equalsIgnoreCase(trimmed)) {
				return flow;
			}
		}
		return null;
	}
}
