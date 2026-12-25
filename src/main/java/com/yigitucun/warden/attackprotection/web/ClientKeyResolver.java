package com.yigitucun.warden.attackprotection.web;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.web.savedrequest.SavedRequest;

/**
 * Lightweight helper to extract OAuth2 {@code client_id} from the current request
 * or existing {@code SPRING_SECURITY_SAVED_REQUEST} session attribute without
 * issuing database queries or creating a new HTTP session.
 */
public final class ClientKeyResolver {

	public static final int MAX_CLIENT_KEY_LENGTH = 128;
	private static final String CLIENT_ID_PARAM = "client_id";
	private static final String SAVED_REQUEST_ATTRIBUTE = "SPRING_SECURITY_SAVED_REQUEST";

	private ClientKeyResolver() {
	}

	public static String resolveFromRequest(HttpServletRequest request) {
		if (request == null) {
			return "";
		}
		String directParam = sanitize(request.getParameter(CLIENT_ID_PARAM));
		if (!directParam.isEmpty()) {
			return directParam;
		}
		HttpSession session = request.getSession(false);
		if (session == null) {
			return "";
		}
		Object attr = session.getAttribute(SAVED_REQUEST_ATTRIBUTE);
		if (attr instanceof SavedRequest savedRequest) {
			String[] values = savedRequest.getParameterValues(CLIENT_ID_PARAM);
			if (values != null && values.length > 0) {
				return sanitize(values[0]);
			}
		}
		return "";
	}

	static String sanitize(String raw) {
		if (raw == null) {
			return "";
		}
		String trimmed = raw.trim();
		if (trimmed.isEmpty() || trimmed.length() > MAX_CLIENT_KEY_LENGTH) {
			return "";
		}
		for (int i = 0; i < trimmed.length(); i++) {
			char c = trimmed.charAt(i);
			if (Character.isWhitespace(c) || Character.isISOControl(c)) {
				return "";
			}
		}
		return trimmed;
	}

}
