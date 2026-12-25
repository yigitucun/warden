package com.yigitucun.warden.email.domain;

import java.util.Locale;

public enum EmailProviderType {

	SMTP(false),
	RESEND(true),
	SENDGRID(true),
	MAILGUN(true),
	AMAZON_SES(false);

	private final boolean httpApi;

	EmailProviderType(boolean httpApi) {
		this.httpApi = httpApi;
	}

	public boolean isHttpApi() {
		return this.httpApi;
	}

	public boolean isSmtp() {
		return !this.httpApi;
	}

	public static EmailProviderType parse(String raw) {
		if (raw == null || raw.isBlank()) {
			return SMTP;
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT).replace('-', '_');
		return EmailProviderType.valueOf(normalized);
	}

}
