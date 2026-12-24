package com.yigitucun.warden.idp.infrastructure;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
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
import java.util.OptionalLong;
import java.util.StringJoiner;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import com.yigitucun.warden.idp.application.ExternalOAuthClient;
import com.yigitucun.warden.idp.application.ExternalUserProfile;
import com.yigitucun.warden.idp.application.FederatedAuthenticationException;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderPreset;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@Component
public class HttpExternalOAuthClient implements ExternalOAuthClient {

	static final int DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;
	private static final int READ_BUFFER_SIZE = 8192;
	private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
	private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);
	private static final Duration BODY_READ_TIMEOUT = Duration.ofSeconds(10);
	private static final String USER_AGENT = "Warden-IAM";
	private static final ScheduledThreadPoolExecutor BODY_TIMEOUT_EXECUTOR = createBodyTimeoutExecutor();

	private final HttpClient httpClient;
	private final JsonMapper jsonMapper;
	private final int maxResponseBytes;
	private final Duration requestTimeout;
	private final Duration bodyReadTimeout;

	@Autowired
	public HttpExternalOAuthClient() {
		this(
				HttpClient.newBuilder()
						.connectTimeout(CONNECT_TIMEOUT)
						.followRedirects(HttpClient.Redirect.NEVER)
						.build(),
				JsonMapper.builder().build(),
				DEFAULT_MAX_RESPONSE_BYTES,
				REQUEST_TIMEOUT,
				BODY_READ_TIMEOUT
		);
	}

	HttpExternalOAuthClient(HttpClient httpClient, JsonMapper jsonMapper) {
		this(httpClient, jsonMapper, DEFAULT_MAX_RESPONSE_BYTES, REQUEST_TIMEOUT, BODY_READ_TIMEOUT);
	}

	HttpExternalOAuthClient(
			HttpClient httpClient,
			JsonMapper jsonMapper,
			int maxResponseBytes,
			Duration requestTimeout,
			Duration bodyReadTimeout
	) {
		if (maxResponseBytes <= 0) {
			throw new IllegalArgumentException("maxResponseBytes must be positive");
		}
		this.httpClient = httpClient;
		this.jsonMapper = jsonMapper;
		this.maxResponseBytes = maxResponseBytes;
		this.requestTimeout = requestTimeout;
		this.bodyReadTimeout = bodyReadTimeout;
	}

	@Override
	public ExternalUserProfile exchangeCodeForProfile(
			IdentityProvider provider,
			String clientSecret,
			String code,
			String redirectUri,
			String expectedNonce,
			String codeVerifier
	) {
		if (provider == null || clientSecret == null || clientSecret.isBlank()
				|| code == null || code.isBlank() || redirectUri == null || redirectUri.isBlank()) {
			throw new FederatedAuthenticationException("invalid_token_request", "Invalid OAuth2 token exchange arguments");
		}

		JsonNode tokenResponse = requestToken(provider, clientSecret, code, redirectUri, codeVerifier);
		String accessToken = textOrNull(tokenResponse, "access_token");
		if (accessToken == null || accessToken.isBlank()) {
			throw new FederatedAuthenticationException("token_exchange_failed", "Provider did not return an access token");
		}

		if (provider.isOidc() && expectedNonce != null) {
			String idToken = textOrNull(tokenResponse, "id_token");
			if (idToken != null && !idToken.isBlank()) {
				verifyIdTokenNonce(idToken, expectedNonce);
			}
		}

		return fetchUserProfile(provider, accessToken);
	}

	private JsonNode requestToken(
			IdentityProvider provider,
			String clientSecret,
			String code,
			String redirectUri,
			String codeVerifier
	) {
		String tokenUri = provider.effectiveTokenUri();
		if (tokenUri == null || tokenUri.isBlank()) {
			throw new FederatedAuthenticationException("token_exchange_failed", "Provider token URI is not configured");
		}
		Map<String, String> params = new LinkedHashMap<>();
		params.put("grant_type", "authorization_code");
		params.put("code", code);
		params.put("redirect_uri", redirectUri);
		params.put("client_id", provider.clientId());
		if (codeVerifier != null && !codeVerifier.isBlank()) {
			params.put("code_verifier", codeVerifier);
		}

		HttpRequest.Builder requestBuilder = HttpRequest.newBuilder()
				.uri(URI.create(tokenUri))
				.timeout(this.requestTimeout)
				.header("Accept", "application/json")
				.header("Content-Type", "application/x-www-form-urlencoded")
				.header("User-Agent", USER_AGENT);

		if (provider.preset().useBasicAuthForTokenExchange()) {
			String basicCredentials = Base64.getEncoder().encodeToString(
					(provider.clientId() + ":" + clientSecret).getBytes(StandardCharsets.UTF_8)
			);
			requestBuilder.header("Authorization", "Basic " + basicCredentials);
		}
		else {
			params.put("client_secret", clientSecret);
		}

		HttpRequest request = requestBuilder
				.POST(HttpRequest.BodyPublishers.ofString(encodeForm(params), StandardCharsets.UTF_8))
				.build();

		BoundedHttpResponse response = send(request, "token_exchange_failed");
		if (response.statusCode() < 200 || response.statusCode() >= 300) {
			throw new FederatedAuthenticationException(
					"token_exchange_failed",
					"Token endpoint returned HTTP " + response.statusCode()
			);
		}
		return parseJson(response.body(), "token_exchange_failed");
	}

	private ExternalUserProfile fetchUserProfile(IdentityProvider provider, String accessToken) {
		String userInfoUri = provider.effectiveUserInfoUri();
		if (userInfoUri == null || userInfoUri.isBlank()) {
			throw new FederatedAuthenticationException("userinfo_failed", "Provider UserInfo URI is not configured");
		}

		IdentityProviderPreset preset = provider.preset();
		String acceptHeader = preset.userInfoAcceptHeader() != null ? preset.userInfoAcceptHeader() : "application/json";
		JsonNode userNode = sendBearerGetJson(userInfoUri, acceptHeader, accessToken, "userinfo_failed");

		String userIdAttr = provider.effectiveUserIdAttribute();
		String externalId = textOrNull(userNode, userIdAttr);
		if (externalId == null || externalId.isBlank()) {
			throw new FederatedAuthenticationException(
					"missing_external_id",
					"Provider UserInfo response missing '" + userIdAttr + "' attribute"
			);
		}

		String email = textOrNull(userNode, provider.effectiveEmailAttribute());
		boolean emailVerified = booleanOrFalse(userNode, "email_verified") || booleanOrFalse(userNode, "verified");

		// Provider-specific email endpoint fallback (e.g., GitHub /user/emails for private emails)
		if (preset.emailsEndpoint() != null) {
			ResolvedEmail resolved = fetchPrimaryVerifiedEmail(preset.emailsEndpoint(), acceptHeader, accessToken);
			if (resolved != null) {
				email = resolved.email();
				emailVerified = resolved.verified();
			}
		}

		String firstName = textOrNull(userNode, "given_name");
		String lastName = textOrNull(userNode, "family_name");
		if (firstName == null && lastName == null) {
			String fullName = textOrNull(userNode, provider.effectiveNameAttribute());
			if (fullName == null && !"name".equals(provider.effectiveNameAttribute())) {
				fullName = textOrNull(userNode, "name");
			}
			String[] split = splitFullName(fullName);
			firstName = split[0];
			lastName = split[1];
		}

		String preferredUsername = preset.usernameAttribute() != null
				? textOrNull(userNode, preset.usernameAttribute())
				: null;

		return new ExternalUserProfile(externalId, email, emailVerified, firstName, lastName, preferredUsername);
	}

	private ResolvedEmail fetchPrimaryVerifiedEmail(String emailsEndpoint, String acceptHeader, String accessToken) {
		HttpRequest request = HttpRequest.newBuilder()
				.uri(URI.create(emailsEndpoint))
				.timeout(this.requestTimeout)
				.header("Accept", acceptHeader)
				.header("Authorization", "Bearer " + accessToken)
				.header("User-Agent", USER_AGENT)
				.GET()
				.build();
		BoundedHttpResponse response = send(request, "userinfo_failed");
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
				.timeout(this.requestTimeout)
				.header("Accept", acceptHeader)
				.header("Authorization", "Bearer " + accessToken)
				.header("User-Agent", USER_AGENT)
				.GET()
				.build();
		BoundedHttpResponse response = send(request, errorReason);
		if (response.statusCode() < 200 || response.statusCode() >= 300) {
			throw new FederatedAuthenticationException(
					errorReason,
					"UserInfo endpoint returned HTTP " + response.statusCode()
			);
		}
		return parseJson(response.body(), errorReason);
	}

	private BoundedHttpResponse send(HttpRequest request, String errorReason) {
		try {
			HttpResponse<InputStream> response = this.httpClient.send(request, HttpResponse.BodyHandlers.ofInputStream());
			int statusCode = response.statusCode();
			if (statusCode < 200 || statusCode >= 300) {
				closeQuietly(response.body());
				return new BoundedHttpResponse(statusCode, "");
			}
			OptionalLong contentLength = response.headers().firstValueAsLong("Content-Length");
			if (contentLength.isPresent() && contentLength.getAsLong() > this.maxResponseBytes) {
				closeQuietly(response.body());
				throw new FederatedAuthenticationException(
						errorReason,
						"External OAuth response exceeds maximum allowed size of " + this.maxResponseBytes + " bytes"
				);
			}
			String body = readCappedBody(response.body(), errorReason);
			return new BoundedHttpResponse(statusCode, body);
		}
		catch (FederatedAuthenticationException ex) {
			throw ex;
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			throw new FederatedAuthenticationException(errorReason, "External OAuth request interrupted", ex);
		}
		catch (IOException ex) {
			throw new FederatedAuthenticationException(errorReason, "External OAuth request failed", ex);
		}
	}

	private String readCappedBody(InputStream bodyStream, String errorReason) throws IOException {
		if (bodyStream == null) {
			return "";
		}
		long timeoutMillis = Math.max(1L, this.bodyReadTimeout.toMillis());
		long deadlineNanos = System.nanoTime() + this.bodyReadTimeout.toNanos();
		Object cancelLock = new Object();
		AtomicBoolean finished = new AtomicBoolean(false);
		AtomicBoolean timedOut = new AtomicBoolean(false);
		Thread readerThread = Thread.currentThread();
		ScheduledFuture<?> timeoutTask = BODY_TIMEOUT_EXECUTOR.schedule(() -> {
			synchronized (cancelLock) {
				if (finished.get()) {
					return;
				}
				timedOut.set(true);
				closeQuietly(bodyStream);
				readerThread.interrupt();
			}
		}, timeoutMillis, TimeUnit.MILLISECONDS);

		try (InputStream in = bodyStream) {
			ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(4096, this.maxResponseBytes));
			byte[] buffer = new byte[Math.min(READ_BUFFER_SIZE, this.maxResponseBytes + 1)];
			int totalRead = 0;
			while (true) {
				if (timedOut.get() || System.nanoTime() >= deadlineNanos) {
					timedOut.set(true);
					throw new FederatedAuthenticationException(
							errorReason,
							"External OAuth response body read timed out after " + timeoutMillis + " ms"
					);
				}
				int maxToRead = Math.min(buffer.length, (this.maxResponseBytes - totalRead) + 1);
				int read = in.read(buffer, 0, maxToRead);
				if (read == -1) {
					break;
				}
				totalRead += read;
				if (totalRead > this.maxResponseBytes) {
					throw new FederatedAuthenticationException(
							errorReason,
							"External OAuth response exceeds maximum allowed size of " + this.maxResponseBytes + " bytes"
					);
				}
				out.write(buffer, 0, read);
			}
			if (timedOut.get()) {
				throw new FederatedAuthenticationException(
						errorReason,
						"External OAuth response body read timed out after " + timeoutMillis + " ms"
				);
			}
			return out.toString(StandardCharsets.UTF_8);
		}
		catch (IOException ex) {
			if (timedOut.get()) {
				throw new FederatedAuthenticationException(
						errorReason,
						"External OAuth response body read timed out after " + timeoutMillis + " ms",
						ex
				);
			}
			throw ex;
		}
		finally {
			timeoutTask.cancel(false);
			synchronized (cancelLock) {
				finished.set(true);
				if (timedOut.get()) {
					Thread.interrupted();
				}
			}
		}
	}

	private static void closeQuietly(InputStream stream) {
		if (stream == null) {
			return;
		}
		try {
			stream.close();
		}
		catch (IOException ignored) {
		}
	}

	private static ScheduledThreadPoolExecutor createBodyTimeoutExecutor() {
		ScheduledThreadPoolExecutor executor = new ScheduledThreadPoolExecutor(1, runnable -> {
			Thread thread = new Thread(runnable, "warden-oauth-body-timeout");
			thread.setDaemon(true);
			return thread;
		});
		executor.setRemoveOnCancelPolicy(true);
		return executor;
	}

	private record BoundedHttpResponse(int statusCode, String body) {
	}

	private JsonNode parseJson(String body, String errorReason) {
		try {
			return this.jsonMapper.readTree(body);
		}
		catch (JacksonException ex) {
			throw new FederatedAuthenticationException(errorReason, "Invalid JSON from external OAuth provider", ex);
		}
	}

	private static JsonNode resolveNode(JsonNode node, String fieldPath) {
		if (node == null || fieldPath == null || fieldPath.isBlank()) {
			return null;
		}
		if (node.has(fieldPath)) {
			return node.get(fieldPath);
		}
		if (fieldPath.indexOf('.') < 0) {
			return null;
		}
		JsonNode current = node;
		for (String segment : fieldPath.split("\\.")) {
			if (segment.isEmpty() || current == null || !current.isObject() || !current.has(segment)) {
				return null;
			}
			current = current.get(segment);
		}
		return current;
	}

	private static String textOrNull(JsonNode node, String field) {
		JsonNode child = resolveNode(node, field);
		if (child == null || child.isNull() || child.isMissingNode() || child.isObject() || child.isArray()) {
			return null;
		}
		String val = child.asString();
		return (val == null || val.isBlank()) ? null : val.trim();
	}

	private static boolean booleanOrFalse(JsonNode node, String field) {
		JsonNode child = resolveNode(node, field);
		if (child == null || child.isNull() || child.isMissingNode() || child.isObject() || child.isArray()) {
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
