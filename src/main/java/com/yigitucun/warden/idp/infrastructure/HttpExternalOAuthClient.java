package com.yigitucun.warden.idp.infrastructure;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.StringJoiner;

import com.yigitucun.warden.idp.application.ExternalOAuthClient;
import com.yigitucun.warden.idp.application.ExternalUserProfile;
import com.yigitucun.warden.idp.application.FederatedAuthenticationException;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@Component
public class HttpExternalOAuthClient implements ExternalOAuthClient {

	private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
	private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);
	private static final String USER_AGENT = "Warden-IAM";

	private final HttpClient httpClient;
	private final JsonMapper jsonMapper;

	@Autowired
	public HttpExternalOAuthClient() {
		this(
				HttpClient.newBuilder()
						.connectTimeout(CONNECT_TIMEOUT)
						.followRedirects(HttpClient.Redirect.NEVER)
						.build(),
				JsonMapper.builder().build()
		);
	}

	HttpExternalOAuthClient(HttpClient httpClient, JsonMapper jsonMapper) {
		this.httpClient = httpClient;
		this.jsonMapper = jsonMapper;
	}

	@Override
	public ExternalUserProfile exchangeCodeForProfile(
			IdentityProvider provider,
			String clientSecret,
			String code,
			String redirectUri,
			String expectedNonce
	) {
		if (provider == null || clientSecret == null || clientSecret.isBlank()
				|| code == null || code.isBlank() || redirectUri == null || redirectUri.isBlank()) {
			throw new FederatedAuthenticationException("invalid_token_request", "Invalid OAuth2 token exchange arguments");
		}

		JsonNode tokenResponse = requestToken(provider, clientSecret, code, redirectUri);
		String accessToken = textOrNull(tokenResponse, "access_token");
		if (accessToken == null || accessToken.isBlank()) {
			throw new FederatedAuthenticationException("token_exchange_failed", "Provider did not return an access token");
		}

		if (provider.providerType().oidc() && expectedNonce != null) {
			String idToken = textOrNull(tokenResponse, "id_token");
			if (idToken != null && !idToken.isBlank()) {
				verifyIdTokenNonce(idToken, expectedNonce);
			}
		}

		return switch (provider.providerType()) {
			case GOOGLE -> fetchGoogleProfile(provider.providerType(), accessToken);
			case GITHUB -> fetchGitHubProfile(provider.providerType(), accessToken);
		};
	}

	private JsonNode requestToken(
			IdentityProvider provider,
			String clientSecret,
			String code,
			String redirectUri
	) {
		Map<String, String> params = new LinkedHashMap<>();
		params.put("grant_type", "authorization_code");
		params.put("code", code);
		params.put("redirect_uri", redirectUri);
		params.put("client_id", provider.clientId());
		params.put("client_secret", clientSecret);

		HttpRequest request = HttpRequest.newBuilder()
				.uri(URI.create(provider.providerType().tokenEndpoint()))
				.timeout(REQUEST_TIMEOUT)
				.header("Accept", "application/json")
				.header("Content-Type", "application/x-www-form-urlencoded")
				.header("User-Agent", USER_AGENT)
				.POST(HttpRequest.BodyPublishers.ofString(encodeForm(params), StandardCharsets.UTF_8))
				.build();

		HttpResponse<String> response = send(request, "token_exchange_failed");
		if (response.statusCode() < 200 || response.statusCode() >= 300) {
			throw new FederatedAuthenticationException(
					"token_exchange_failed",
					"Token endpoint returned HTTP " + response.statusCode()
			);
		}
		return parseJson(response.body(), "token_exchange_failed");
	}

	private ExternalUserProfile fetchGoogleProfile(IdentityProviderType type, String accessToken) {
		JsonNode userInfo = sendBearerGetJson(type.userInfoEndpoint(), "application/json", accessToken, "userinfo_failed");
		String sub = textOrNull(userInfo, "sub");
		if (sub == null || sub.isBlank()) {
			throw new FederatedAuthenticationException("missing_external_id", "Google UserInfo response missing sub claim");
		}
		String email = textOrNull(userInfo, "email");
		boolean emailVerified = booleanOrFalse(userInfo, "email_verified");
		String firstName = textOrNull(userInfo, "given_name");
		String lastName = textOrNull(userInfo, "family_name");
		if (firstName == null && lastName == null) {
			String[] split = splitFullName(textOrNull(userInfo, "name"));
			firstName = split[0];
			lastName = split[1];
		}
		return new ExternalUserProfile(sub, email, emailVerified, firstName, lastName, null);
	}

	private ExternalUserProfile fetchGitHubProfile(IdentityProviderType type, String accessToken) {
		JsonNode userNode = sendBearerGetJson(
				type.userInfoEndpoint(),
				"application/vnd.github+json",
				accessToken,
				"userinfo_failed"
		);
		String id = textOrNull(userNode, "id");
		if (id == null || id.isBlank()) {
			throw new FederatedAuthenticationException("missing_external_id", "GitHub user response missing id");
		}
		String login = textOrNull(userNode, "login");
		String[] nameParts = splitFullName(textOrNull(userNode, "name"));
		String email = textOrNull(userNode, "email");
		boolean emailVerified = false;

		if (type.emailsEndpoint() != null) {
			ResolvedEmail resolved = fetchGitHubPrimaryVerifiedEmail(type.emailsEndpoint(), accessToken);
			if (resolved != null) {
				email = resolved.email();
				emailVerified = resolved.verified();
			}
		}

		return new ExternalUserProfile(id, email, emailVerified, nameParts[0], nameParts[1], login);
	}

	private ResolvedEmail fetchGitHubPrimaryVerifiedEmail(String emailsEndpoint, String accessToken) {
		HttpRequest request = HttpRequest.newBuilder()
				.uri(URI.create(emailsEndpoint))
				.timeout(REQUEST_TIMEOUT)
				.header("Accept", "application/vnd.github+json")
				.header("Authorization", "Bearer " + accessToken)
				.header("User-Agent", USER_AGENT)
				.GET()
				.build();
		HttpResponse<String> response = send(request, "userinfo_failed");
		if (response.statusCode() < 200 || response.statusCode() >= 300) {
			return null;
		}
		JsonNode array = parseJson(response.body(), "userinfo_failed");
		if (!array.isArray()) {
			return null;
		}

		ResolvedEmail primaryVerified = null;
		ResolvedEmail anyVerified = null;
		ResolvedEmail primaryUnverified = null;
		for (JsonNode entry : array) {
			String addr = textOrNull(entry, "email");
			if (addr == null || addr.isBlank()) {
				continue;
			}
			boolean primary = booleanOrFalse(entry, "primary");
			boolean verified = booleanOrFalse(entry, "verified");
			if (primary && verified) {
				primaryVerified = new ResolvedEmail(addr, true);
				break;
			}
			if (verified && anyVerified == null) {
				anyVerified = new ResolvedEmail(addr, true);
			}
			if (primary && primaryUnverified == null) {
				primaryUnverified = new ResolvedEmail(addr, false);
			}
		}
		if (primaryVerified != null) {
			return primaryVerified;
		}
		if (anyVerified != null) {
			return anyVerified;
		}
		return primaryUnverified;
	}

	private void verifyIdTokenNonce(String idToken, String expectedNonce) {
		String[] parts = idToken.split("\\.");
		if (parts.length < 2) {
			throw new FederatedAuthenticationException("invalid_id_token", "Malformed OIDC ID token");
		}
		byte[] payloadBytes;
		try {
			payloadBytes = Base64.getUrlDecoder().decode(parts[1]);
		}
		catch (IllegalArgumentException ex) {
			throw new FederatedAuthenticationException("invalid_id_token", "Invalid Base64URL in OIDC ID token", ex);
		}
		JsonNode payload = parseJson(new String(payloadBytes, StandardCharsets.UTF_8), "invalid_id_token");
		String actualNonce = textOrNull(payload, "nonce");
		if (actualNonce == null || !MessageDigest.isEqual(
				expectedNonce.getBytes(StandardCharsets.UTF_8),
				actualNonce.getBytes(StandardCharsets.UTF_8)
		)) {
			throw new FederatedAuthenticationException("nonce_mismatch", "OIDC ID token nonce mismatch");
		}
	}

	private JsonNode sendBearerGetJson(String endpoint, String acceptHeader, String accessToken, String errorReason) {
		HttpRequest request = HttpRequest.newBuilder()
				.uri(URI.create(endpoint))
				.timeout(REQUEST_TIMEOUT)
				.header("Accept", acceptHeader)
				.header("Authorization", "Bearer " + accessToken)
				.header("User-Agent", USER_AGENT)
				.GET()
				.build();
		HttpResponse<String> response = send(request, errorReason);
		if (response.statusCode() < 200 || response.statusCode() >= 300) {
			throw new FederatedAuthenticationException(
					errorReason,
					"UserInfo endpoint returned HTTP " + response.statusCode()
			);
		}
		return parseJson(response.body(), errorReason);
	}

	private HttpResponse<String> send(HttpRequest request, String errorReason) {
		try {
			return this.httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			throw new FederatedAuthenticationException(errorReason, "External OAuth request interrupted", ex);
		}
		catch (IOException ex) {
			throw new FederatedAuthenticationException(errorReason, "External OAuth request failed", ex);
		}
	}

	private JsonNode parseJson(String body, String errorReason) {
		try {
			return this.jsonMapper.readTree(body);
		}
		catch (JacksonException ex) {
			throw new FederatedAuthenticationException(errorReason, "Invalid JSON from external OAuth provider", ex);
		}
	}

	private static String textOrNull(JsonNode node, String field) {
		if (node == null || !node.has(field)) {
			return null;
		}
		JsonNode child = node.get(field);
		if (child == null || child.isNull() || child.isMissingNode()) {
			return null;
		}
		String val = child.asString();
		return (val == null || val.isBlank()) ? null : val.trim();
	}

	private static boolean booleanOrFalse(JsonNode node, String field) {
		if (node == null || !node.has(field)) {
			return false;
		}
		JsonNode child = node.get(field);
		if (child == null || child.isNull() || child.isMissingNode()) {
			return false;
		}
		if (child.isBoolean()) {
			return child.asBoolean();
		}
		return "true".equalsIgnoreCase(child.asString());
	}

	private static String[] splitFullName(String fullName) {
		if (fullName == null || fullName.isBlank()) {
			return new String[] {null, null};
		}
		String trimmed = fullName.trim();
		int spaceIdx = trimmed.indexOf(' ');
		if (spaceIdx < 0) {
			return new String[] {trimmed, null};
		}
		String first = trimmed.substring(0, spaceIdx).trim();
		String last = trimmed.substring(spaceIdx + 1).trim();
		return new String[] {first.isEmpty() ? null : first, last.isEmpty() ? null : last};
	}

	private static String encodeForm(Map<String, String> params) {
		StringJoiner joiner = new StringJoiner("&");
		for (Map.Entry<String, String> entry : params.entrySet()) {
			joiner.add(
					URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8)
							+ "="
							+ URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8)
			);
		}
		return joiner.toString();
	}

	private record ResolvedEmail(String email, boolean verified) {
	}

}
