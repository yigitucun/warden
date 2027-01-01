package com.yigitucun.warden.attackprotection.application;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.function.Predicate;
import java.util.regex.Pattern;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.web.util.UriUtils;

/**
 * Helper to extract a bounded, validated OAuth2 {@code client_id} from the existing
 * {@code SPRING_SECURITY_SAVED_REQUEST} session attribute or, when verified against the
 * realm's known OAuth2 clients, from the current request query parameters.
 *
 * <p>Never creates a new HTTP session and never emits unvalidated caller-supplied
 * {@code client_id} values (preventing high-cardinality bloat in {@code security_metric_buckets}).
 */
public final class ClientKeyResolver {

	public static final int MAX_CLIENT_KEY_LENGTH = 128;
	private static final String CLIENT_ID_PARAM = "client_id";
	private static final String SAVED_REQUEST_ATTRIBUTE = "SPRING_SECURITY_SAVED_REQUEST";
	private static final Pattern MATRIX_PARAM_PATTERN = Pattern.compile(";[^/]*");
	private static final Pattern MULTI_SLASH_PATTERN = Pattern.compile("//+");
	private static final String REALMS_PREFIX = "/realms/";
	private static final String AUTHORIZE_SUFFIX = "/oauth2/authorize";

	private ClientKeyResolver() {
	}

	/**
	 * Extracts {@code client_id} strictly from an existing {@code SavedRequest} in session.
	 * Raw query parameters are ignored because no realm allowlist validator was supplied.
	 */
	public static String resolveFromRequest(HttpServletRequest request) {
		return resolveFromRequest(request, null);
	}

	/**
	 * Extracts {@code client_id} from the existing {@code SavedRequest} session attribute,
	 * or from the {@code client_id} request parameter only if {@code isKnownClient} accepts it.
	 */
	public static String resolveFromRequest(HttpServletRequest request, Predicate<String> isKnownClient) {
		if (request == null) {
			return "";
		}
		String savedClient = resolveFromSavedRequest(request);
		if (!savedClient.isEmpty()) {
			return savedClient;
		}
		if (isKnownClient == null) {
			return "";
		}
		String directParam = sanitize(request.getParameter(CLIENT_ID_PARAM));
		if (directParam.isEmpty()) {
			return "";
		}
		return isKnownClient.test(directParam) ? directParam : "";
	}

	public static String resolveFromRequest(
			HttpServletRequest request,
			UUID realmId,
			OAuth2ClientService clientService
	) {
		if (request == null) {
			return "";
		}
		if (realmId == null || clientService == null) {
			return resolveFromRequest(request);
		}
		return resolveFromRequest(request, candidate -> clientService.isKnownClientId(realmId, candidate));
	}

	/**
	 * Extracts a pending OAuth2 {@code client_id} strictly from an existing {@code SavedRequest}
	 * whose target path matches {@code /realms/{realmName}/oauth2/authorize}.
	 *
	 * <p>Never creates an HTTP session and never reads raw query parameters from the current request.
	 */
	public static String resolvePendingOAuth2ClientId(HttpServletRequest request, String realmName) {
		if (request == null || realmName == null || realmName.isBlank()) {
			return null;
		}
		HttpSession session = request.getSession(false);
		if (session == null) {
			return null;
		}
		Object attr = session.getAttribute(SAVED_REQUEST_ATTRIBUTE);
		if (!(attr instanceof SavedRequest savedRequest)) {
			return null;
		}
		String redirectUrl = savedRequest.getRedirectUrl();
		if (redirectUrl == null || redirectUrl.isBlank()) {
			return null;
		}
		String path;
		try {
			path = URI.create(redirectUrl).getRawPath();
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
		if (path == null || path.isBlank()) {
			return null;
		}
		String contextPath = request.getContextPath();
		if (contextPath != null && !contextPath.isEmpty() && path.startsWith(contextPath)) {
			path = path.substring(contextPath.length());
		}
		String normalizedPath = normalizePathForMatching(path);
		if (!normalizedPath.startsWith(REALMS_PREFIX) || !normalizedPath.endsWith(AUTHORIZE_SUFFIX)) {
			return null;
		}
		String realmSegment = normalizedPath.substring(
				REALMS_PREFIX.length(), normalizedPath.length() - AUTHORIZE_SUFFIX.length());
		if (realmSegment.isEmpty() || realmSegment.indexOf('/') >= 0
				|| !realmSegment.equalsIgnoreCase(realmName.trim())) {
			return null;
		}
		String clientId = extractClientId(savedRequest);
		return clientId.isEmpty() ? null : clientId;
	}

	public static String normalizePathForMatching(String rawPath) {
		if (rawPath == null || rawPath.isBlank()) {
			return "";
		}
		String decoded;
		try {
			decoded = UriUtils.decode(rawPath, StandardCharsets.UTF_8);
		}
		catch (IllegalArgumentException ex) {
			return "";
		}
		String withoutMatrix = MATRIX_PARAM_PATTERN.matcher(decoded).replaceAll("");
		String collapsed = MULTI_SLASH_PATTERN.matcher(withoutMatrix).replaceAll("/");
		int end = collapsed.length();
		while (end > 1 && collapsed.charAt(end - 1) == '/') {
			end--;
		}
		return collapsed.substring(0, end);
	}

	private static String resolveFromSavedRequest(HttpServletRequest request) {
		HttpSession session = request.getSession(false);
		if (session == null) {
			return "";
		}
		Object attr = session.getAttribute(SAVED_REQUEST_ATTRIBUTE);
		if (attr instanceof SavedRequest savedRequest) {
			return extractClientId(savedRequest);
		}
		return "";
	}

	private static String extractClientId(SavedRequest savedRequest) {
		String[] values = savedRequest.getParameterValues(CLIENT_ID_PARAM);
		if (values != null && values.length > 0) {
			return sanitize(values[0]);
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
