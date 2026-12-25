package com.yigitucun.warden.email.domain;

import java.time.Instant;
import java.util.UUID;

public record RealmEmailTemplate(
		UUID realmId,
		EmailTemplateKey templateKey,
		boolean enabled,
		String fromAddress,
		String subject,
		String bodyHtml,
		String bodyText,
		String redirectUrl,
		Integer urlLifetimeSeconds,
		Instant updatedAt
) {

	public static final int MAX_FROM_LENGTH = 255;
	public static final int MAX_SUBJECT_LENGTH = 255;
	public static final int MAX_BODY_HTML_LENGTH = 100_000;
	public static final int MAX_BODY_TEXT_LENGTH = 50_000;
	public static final int MAX_REDIRECT_URL_LENGTH = 512;
	public static final int MIN_URL_LIFETIME_SECONDS = 60;
	public static final int MAX_URL_LIFETIME_SECONDS = 604_800;

	public RealmEmailTemplate {
		fromAddress = fromAddress != null ? fromAddress : "";
		subject = subject != null ? subject : "";
		bodyHtml = bodyHtml != null ? bodyHtml : "";
		bodyText = bodyText != null ? bodyText : "";
	}

	public int effectiveUrlLifetimeSeconds() {
		if (this.urlLifetimeSeconds != null) {
			return Math.clamp(this.urlLifetimeSeconds, MIN_URL_LIFETIME_SECONDS, MAX_URL_LIFETIME_SECONDS);
		}
		Integer fallback = this.templateKey != null ? this.templateKey.defaultUrlLifetimeSeconds() : null;
		return fallback != null ? fallback : 3_600;
	}

}
