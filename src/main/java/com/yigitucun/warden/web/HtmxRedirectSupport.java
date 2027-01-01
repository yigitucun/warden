package com.yigitucun.warden.web;

import java.io.IOException;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Issues a full-page {@code HX-Redirect} for HTMX requests (including {@code hx-boost}
 * navigations) so cross-layout redirects such as session expiration to {@code /login}
 * reload {@code <head>} assets (branding theme CSS, fonts, passkey/captcha scripts)
 * instead of performing a partial {@code <body>} swap.
 */
public final class HtmxRedirectSupport {

	public static final String HX_REQUEST_HEADER = "HX-Request";
	public static final String HX_REDIRECT_HEADER = "HX-Redirect";

	private HtmxRedirectSupport() {
	}

	public static boolean isHtmxRequest(HttpServletRequest request) {
		return "true".equalsIgnoreCase(request.getHeader(HX_REQUEST_HEADER));
	}

	public static void sendRedirect(
			HttpServletRequest request,
			HttpServletResponse response,
			String location
	) throws IOException {
		if (isHtmxRequest(request)) {
			response.setStatus(HttpServletResponse.SC_OK);
			response.setHeader(HX_REDIRECT_HEADER, location);
			return;
		}
		response.sendRedirect(location);
	}

}
