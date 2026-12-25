package com.yigitucun.warden.attackprotection.domain;

import java.util.Locale;

public enum BotDetectionProvider {

	TURNSTILE("cf-turnstile-response", true),
	ALTCHA("altcha", false),
	RECAPTCHA_V2("g-recaptcha-response", true),
	HCAPTCHA("h-captcha-response", true);

	private final String responseParamName;
	private final boolean requiresRemoteKeys;

	BotDetectionProvider(String responseParamName, boolean requiresRemoteKeys) {
		this.responseParamName = responseParamName;
		this.requiresRemoteKeys = requiresRemoteKeys;
	}

	public String responseParamName() {
		return this.responseParamName;
	}

	public boolean requiresRemoteKeys() {
		return this.requiresRemoteKeys;
	}

	public static BotDetectionProvider parse(String raw) {
		if (raw == null || raw.isBlank()) {
			return TURNSTILE;
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT).replace('-', '_');
		return BotDetectionProvider.valueOf(normalized);
	}

}
