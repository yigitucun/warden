package com.yigitucun.warden.web;

/**
 * Shared HTTP security header directives and request attribute names used across
 * web controllers and servlet security filters.
 */
public final class SecurityHeaderConstants {

	public static final String CONTENT_SECURITY_POLICY =
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
					+ "font-src 'self'; img-src 'self' data: https:; connect-src 'self'; "
					+ "base-uri 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'none'";

	public static final String OAUTH2_CONTENT_SECURITY_POLICY =
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
					+ "font-src 'self'; img-src 'self' data: https:; connect-src 'self'; "
					+ "base-uri 'self'; object-src 'none'; frame-ancestors 'none'";

	public static final String PERMISSIONS_POLICY =
			"geolocation=(), microphone=(), camera=(), payment=(), usb=()";

	public static final String TURNSTILE_REQUIRED_ATTRIBUTE = "warden.turnstile.required";
	public static final String BOT_PROVIDER_ATTRIBUTE = "warden.bot.provider";

	private SecurityHeaderConstants() {
	}

}
