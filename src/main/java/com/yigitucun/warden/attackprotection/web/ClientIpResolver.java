package com.yigitucun.warden.attackprotection.web;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Proxy-safe client IP resolution helper for Attack Protection.
 *
 * <p>Relies exclusively on {@link HttpServletRequest#getRemoteAddr()} so forwarded headers
 * ({@code Forwarded} / {@code X-Forwarded-For}) are only honored when explicitly enabled via
 * Spring's {@code server.forward-headers-strategy} ({@code framework} or {@code native})
 * behind a trusted reverse proxy. Never parses raw client-supplied forwarding headers.
 */
public final class ClientIpResolver {

	private ClientIpResolver() {
	}

	public static String resolve(HttpServletRequest request) {
		if (request == null) {
			return null;
		}
		String remoteAddr = request.getRemoteAddr();
		if (remoteAddr == null) {
			return null;
		}
		String trimmed = remoteAddr.trim();
		return trimmed.isEmpty() ? null : trimmed;
	}

}
