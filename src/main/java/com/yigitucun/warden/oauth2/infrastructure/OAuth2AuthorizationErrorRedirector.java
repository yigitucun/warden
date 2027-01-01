package com.yigitucun.warden.oauth2.infrastructure;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.util.StringUtils;
import tools.jackson.databind.json.JsonMapper;

/**
 * Shared guard against Open Redirect on OAuth2/OIDC authorization error responses.
 *
 * <p>Redirects to {@code redirect_uri} with {@code error}, optional {@code error_description},
 * and optional {@code state} <strong>only</strong> when the current realm resolves a valid,
 * enabled {@code client_id} whose registered {@code redirect_uris} exact-match the supplied
 * {@code redirect_uri}. Otherwise responds directly with HTTP 400 JSON.
 */
final class OAuth2AuthorizationErrorRedirector {

	private static final int MAX_REDIRECT_URI_LENGTH = 2048;
	private static final Set<String> FORBIDDEN_SCHEMES = Set.of(
			"javascript", "data", "vbscript", "file", "blob", "about"
	);
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	private final OAuth2ClientService clientService;

	OAuth2AuthorizationErrorRedirector(OAuth2ClientService clientService) {
		this.clientService = clientService;
	}

	void sendError(
			HttpServletRequest request,
			HttpServletResponse response,
			String errorCode,
			@Nullable String errorDescription
	) throws IOException {
		String validatedRedirectUri = resolveValidatedRedirectUri(request);
		if (validatedRedirectUri == null) {
			writeBadRequestJson(response, errorCode, errorDescription);
			return;
		}
		String state = getSingleNonBlankParameter(request, OAuth2ParameterNames.STATE);
		String location = buildErrorRedirectUrl(validatedRedirectUri, errorCode, errorDescription, state);
		response.sendRedirect(location);
	}

	private @Nullable String resolveValidatedRedirectUri(HttpServletRequest request) {
		Realm realm = RealmContext.currentOptional().orElse(null);
		if (realm == null) {
			return null;
		}
		String clientId = getSingleNonBlankParameter(request, OAuth2ParameterNames.CLIENT_ID);
		String redirectUri = getSingleNonBlankParameter(request, OAuth2ParameterNames.REDIRECT_URI);
		if (clientId == null || redirectUri == null) {
			return null;
		}
		OAuth2Client client = this.clientService.findByClientId(realm.id(), clientId.trim())
				.filter(OAuth2Client::enabled)
				.orElse(null);
		if (client == null) {
			return null;
		}
		return matchRegisteredRedirectUri(client, redirectUri);
	}

	static @Nullable String matchRegisteredRedirectUri(OAuth2Client client, @Nullable String requestedRedirectUri) {
		if (!isSafeRegisteredRedirectUri(requestedRedirectUri)) {
			return null;
		}
		for (String registeredUri : client.redirectUris()) {
			if (registeredUri != null
					&& registeredUri.equals(requestedRedirectUri)
					&& isSafeRegisteredRedirectUri(registeredUri)) {
				return registeredUri;
			}
		}
		return null;
	}

	static boolean isSafeRegisteredRedirectUri(@Nullable String candidate) {
		if (candidate == null || candidate.isBlank() || candidate.length() > MAX_REDIRECT_URI_LENGTH) {
			return false;
		}
		if (candidate.startsWith("//") || candidate.contains("\\")) {
			return false;
		}
		for (int i = 0; i < candidate.length(); i++) {
			char ch = candidate.charAt(i);
			if (ch < 0x20 || ch == 0x7F || Character.isWhitespace(ch)) {
				return false;
			}
		}
		URI uri;
		try {
			uri = URI.create(candidate);
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
		String scheme = uri.getScheme();
		if (scheme == null || scheme.isBlank()) {
			return false;
		}
		String lowerScheme = scheme.toLowerCase(Locale.ROOT);
		if (FORBIDDEN_SCHEMES.contains(lowerScheme)) {
			return false;
		}
		if ("http".equals(lowerScheme) || "https".equals(lowerScheme)) {
			if (uri.getHost() == null || uri.getHost().isBlank() || uri.getRawUserInfo() != null) {
				return false;
			}
		}
		return true;
	}

	static String buildErrorRedirectUrl(
			String redirectUri,
			String errorCode,
			@Nullable String errorDescription,
			@Nullable String state
	) {
		String base = redirectUri;
		String fragment = null;
		int hashIdx = redirectUri.indexOf('#');
		if (hashIdx >= 0) {
			base = redirectUri.substring(0, hashIdx);
			fragment = redirectUri.substring(hashIdx);
		}
		StringBuilder url = new StringBuilder(base);
		char separator = base.indexOf('?') >= 0 ? '&' : '?';
		url.append(separator + "error=" + percentEncode(errorCode));
		if (StringUtils.hasText(errorDescription)) {
			url.append("&error_description=" + percentEncode(errorDescription));
		}
		if (StringUtils.hasText(state)) {
			url.append("&state=" + percentEncode(state));
		}
		if (fragment != null) {
			url.append(fragment);
		}
		return url.toString();
	}

	private static void writeBadRequestJson(
			HttpServletResponse response,
			String errorCode,
			@Nullable String errorDescription
	) throws IOException {
		response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
		response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
		response.setHeader(HttpHeaders.PRAGMA, "no-cache");
		response.setContentType(MediaType.APPLICATION_JSON_VALUE);
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		Map<String, String> body = new LinkedHashMap<>();
		body.put("error", errorCode);
		if (StringUtils.hasText(errorDescription)) {
			body.put("error_description", errorDescription);
		}
		JSON_MAPPER.writeValue(response.getWriter(), body);
	}

	static @Nullable String getSingleNonBlankParameter(HttpServletRequest request, String name) {
		String[] values = request.getParameterValues(name);
		if (values == null || values.length != 1 || !StringUtils.hasText(values[0])) {
			return null;
		}
		return values[0];
	}

	private static String percentEncode(String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
	}

}
