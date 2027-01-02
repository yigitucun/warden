package com.yigitucun.warden.idp.infrastructure;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.StringJoiner;
import java.util.regex.Pattern;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.yigitucun.warden.idp.application.ExternalOAuthClient;
import com.yigitucun.warden.idp.application.ExternalUserProfile;
import com.yigitucun.warden.idp.application.FederatedAuthenticationException;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderPreset;
import com.yigitucun.warden.jwk.application.WardenJwtDecoder;
import com.yigitucun.warden.outbound.OutboundUrlValidator;
import com.yigitucun.warden.outbound.PinnedOutboundHttpClient;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@Component
public class HttpExternalOAuthClient implements ExternalOAuthClient {

	static final int DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;
	private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
	private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);
	private static final Duration BODY_READ_TIMEOUT = Duration.ofSeconds(10);
	private static final Duration JWKS_CACHE_TTL = Duration.ofMinutes(5);
	private static final Duration JWKS_REFRESH_COOLDOWN = Duration.ofSeconds(30);
	private static final int MAX_JWKS_RESPONSE_BYTES = 262_144;
	private static final String USER_AGENT = "Warden-IAM";
	private static final String MICROSOFT_ISSUER_PREFIX = "https://login.microsoftonline.com/";
	private static final String MICROSOFT_ISSUER_SUFFIX = "/v2.0";
	private static final String MICROSOFT_COMMON_ISSUER = "https://login.microsoftonline.com/common/v2.0";
	private static final String MICROSOFT_ORGANIZATIONS_ISSUER = "https://login.microsoftonline.com/organizations/v2.0";
	private static final String MICROSOFT_CONSUMERS_ISSUER = "https://login.microsoftonline.com/consumers/v2.0";
	private static final String MICROSOFT_CONSUMER_TENANT_ID = "9188040d-6c67-4c5b-b112-36a304b66dad";
	private static final Pattern UUID_PATTERN = Pattern.compile(
			"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");

	private static final Set<JWSAlgorithm> ALLOWED_ID_TOKEN_ALGS = Set.of(
			JWSAlgorithm.RS256,
			JWSAlgorithm.RS384,
			JWSAlgorithm.RS512,
			JWSAlgorithm.PS256,
			JWSAlgorithm.PS384,
			JWSAlgorithm.PS512,
			JWSAlgorithm.ES256,
			JWSAlgorithm.ES384,
			JWSAlgorithm.ES512,
			JWSAlgorithm.EdDSA
	);

	private final PinnedOutboundHttpClient outboundClient;
	private final JsonMapper jsonMapper;
	private final int maxResponseBytes;
	private final Duration connectTimeout;
	private final Duration requestTimeout;
	private final Duration bodyReadTimeout;
	private final Cache<String, CachedJwkSet> jwksCache = Caffeine.newBuilder()
			.maximumSize(500)
			.expireAfterWrite(JWKS_CACHE_TTL)
			.build();

	@Autowired
	public HttpExternalOAuthClient(
			@Value("${warden.idp.allow-insecure-targets:false}") boolean allowInsecureTargets
	) {
		this(
				new OutboundUrlValidator(allowInsecureTargets),
				JsonMapper.builder().build(),
				DEFAULT_MAX_RESPONSE_BYTES,
				CONNECT_TIMEOUT,
				REQUEST_TIMEOUT,
				BODY_READ_TIMEOUT
		);
	}

	public HttpExternalOAuthClient() {
		this(false);
	}

	public HttpExternalOAuthClient(OutboundUrlValidator urlValidator) {
		this(
				urlValidator,
				JsonMapper.builder().build(),
				DEFAULT_MAX_RESPONSE_BYTES,
				CONNECT_TIMEOUT,
				REQUEST_TIMEOUT,
				BODY_READ_TIMEOUT
		);
	}

	HttpExternalOAuthClient(
			OutboundUrlValidator urlValidator,
			JsonMapper jsonMapper,
			int maxResponseBytes,
			Duration requestTimeout,
			Duration bodyReadTimeout
	) {
		this(urlValidator, jsonMapper, maxResponseBytes, CONNECT_TIMEOUT, requestTimeout, bodyReadTimeout);
	}

	HttpExternalOAuthClient(
			OutboundUrlValidator urlValidator,
			JsonMapper jsonMapper,
			int maxResponseBytes,
			Duration connectTimeout,
			Duration requestTimeout,
			Duration bodyReadTimeout
	) {
		if (maxResponseBytes <= 0) {
			throw new IllegalArgumentException("maxResponseBytes must be positive");
		}
		this.outboundClient = new PinnedOutboundHttpClient(urlValidator);
		this.jsonMapper = jsonMapper;
		this.maxResponseBytes = maxResponseBytes;
		this.connectTimeout = connectTimeout;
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

		String verifiedIdTokenSub = null;
		if (provider.isOidc()) {
			String idToken = textOrNull(tokenResponse, "id_token");
			if (idToken == null || idToken.isBlank()) {
				throw new FederatedAuthenticationException("missing_id_token", "OIDC provider did not return an id_token");
			}
			if (expectedNonce == null || expectedNonce.isBlank()) {
				throw new FederatedAuthenticationException("missing_nonce", "OIDC login requires an expected nonce");
			}
			verifiedIdTokenSub = verifyOidcIdToken(provider, idToken, expectedNonce);
		}

		ExternalUserProfile profile = fetchUserProfile(provider, accessToken);
		if (verifiedIdTokenSub != null && !verifiedIdTokenSub.equals(profile.externalUserId())) {
			throw new FederatedAuthenticationException("sub_mismatch", "OIDC ID token subject does not match UserInfo subject");
		}
		return profile;
	}

	private String verifyOidcIdToken(IdentityProvider provider, String rawIdToken, String expectedNonce) {
		String expectedIssuer = provider.effectiveIssuerUri();
		if (expectedIssuer == null || expectedIssuer.isBlank()) {
			throw new FederatedAuthenticationException("missing_issuer_uri", "OIDC provider issuer URI is not configured");
		}
		String jwkSetUri = provider.effectiveJwkSetUri();
		if (jwkSetUri == null || jwkSetUri.isBlank()) {
			throw new FederatedAuthenticationException("missing_jwks_uri", "OIDC provider JWKS URI is not configured");
		}

		SignedJWT signedJwt = parseSignedJwt(rawIdToken);
		JWSAlgorithm jwsAlg = signedJwt.getHeader().getAlgorithm();
		if (jwsAlg == null || !ALLOWED_ID_TOKEN_ALGS.contains(jwsAlg)) {
			throw new FederatedAuthenticationException("invalid_id_token", "Unsupported OIDC ID token signing algorithm");
		}

		String keyId = signedJwt.getHeader().getKeyID();
		JWKSet jwkSet = resolveJwkSet(jwkSetUri, keyId);
		Jwt verified = decodeAndValidateIdToken(signedJwt, jwsAlg, jwkSet, expectedIssuer, provider.clientId(), expectedNonce);

		String subject = verified.getSubject();
		if (subject == null || subject.isBlank()) {
			throw new FederatedAuthenticationException("invalid_id_token", "OIDC ID token subject claim is missing");
		}
		return subject.trim();
	}

	private SignedJWT parseSignedJwt(String rawIdToken) {
		try {
			JWT parsed = JWTParser.parse(rawIdToken);
			if (!(parsed instanceof SignedJWT signedJwt)) {
				throw new FederatedAuthenticationException("invalid_id_token", "OIDC ID token must be a signed JWT");
			}
			return signedJwt;
		}
		catch (ParseException ex) {
			throw new FederatedAuthenticationException("invalid_id_token", "Malformed OIDC ID token", ex);
		}
	}

	private JWKSet resolveJwkSet(String jwkSetUri, String keyId) {
		CachedJwkSet cached = this.jwksCache.getIfPresent(jwkSetUri);
		Instant now = Instant.now();
		if (cached != null) {
			boolean kidPresent = keyId == null || keyId.isBlank() || cached.jwkSet().getKeyByKeyId(keyId) != null;
			if (kidPresent || cached.fetchedAt().plus(JWKS_REFRESH_COOLDOWN).isAfter(now)) {
				return cached.jwkSet();
			}
		}

		PinnedOutboundHttpClient.OutboundHttpRequest req = new PinnedOutboundHttpClient.OutboundHttpRequest(
				jwkSetUri,
				"JWKS URI",
				OutboundUrlValidator.DEFAULT_MAX_URL_LENGTH,
				"GET",
				Map.of(
						"Accept", "application/jwk-set+json, application/json",
						"User-Agent", USER_AGENT
				),
				null,
				this.connectTimeout,
				this.requestTimeout,
				this.bodyReadTimeout,
				MAX_JWKS_RESPONSE_BYTES,
				false,
				false
		);
		PinnedOutboundHttpClient.OutboundHttpResponse response = executeOutbound(req, "jwks_fetch_failed");
		if (response.statusCode() < 200 || response.statusCode() >= 300) {
			throw new FederatedAuthenticationException(
					"jwks_fetch_failed",
					"Provider JWKS endpoint returned HTTP " + response.statusCode()
			);
		}
		try {
			JWKSet loaded = JWKSet.parse(response.body()).toPublicJWKSet();
			this.jwksCache.put(jwkSetUri, new CachedJwkSet(loaded, now));
			return loaded;
		}
		catch (ParseException ex) {
			throw new FederatedAuthenticationException("jwks_fetch_failed", "Invalid JWKS JSON from external OIDC provider", ex);
		}
	}

	private static Jwt decodeAndValidateIdToken(
			SignedJWT signedJwt,
			JWSAlgorithm jwsAlg,
			JWKSet jwkSet,
			String expectedIssuer,
			String expectedClientId,
			String expectedNonce
	) {
		OAuth2TokenValidator<Jwt> claimsValidator = jwt -> {
			if (jwt.getExpiresAt() == null) {
				return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_id_token", "Missing exp claim", null));
			}
			List<String> audience = jwt.getAudience();
			if (audience == null || !audience.contains(expectedClientId)) {
				return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_id_token", "Audience mismatch", null));
			}
			String azp = jwt.getClaimAsString("azp");
			if ((audience.size() > 1 && !expectedClientId.equals(azp))
					|| (azp != null && !azp.isBlank() && !expectedClientId.equals(azp))) {
				return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_id_token", "Authorized party mismatch", null));
			}
			String actualNonce = jwt.getClaimAsString("nonce");
			if (actualNonce == null || !MessageDigest.isEqual(
					expectedNonce.getBytes(StandardCharsets.UTF_8),
					actualNonce.getBytes(StandardCharsets.UTF_8)
			)) {
				return OAuth2TokenValidatorResult.failure(new OAuth2Error("nonce_mismatch", "OIDC ID token nonce mismatch", null));
			}
			String subject = jwt.getSubject();
			if (subject == null || subject.isBlank()) {
				return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_id_token", "Missing sub claim", null));
			}
			return OAuth2TokenValidatorResult.success();
		};
		OAuth2TokenValidator<Jwt> tokenValidator = new DelegatingOAuth2TokenValidator<>(
				new JwtTimestampValidator(),
				createIssuerValidator(expectedIssuer),
				claimsValidator
		);

		try {
			if (JWSAlgorithm.EdDSA.equals(jwsAlg)) {
				return WardenJwtDecoder.decodeEdDsa(signedJwt, new ImmutableJWKSet<>(jwkSet), tokenValidator);
			}
			DefaultJWTProcessor<SecurityContext> jwtProcessor = new DefaultJWTProcessor<>();
			jwtProcessor.setJWSKeySelector(new JWSVerificationKeySelector<>(jwsAlg, new ImmutableJWKSet<>(jwkSet)));
			NimbusJwtDecoder decoder = new NimbusJwtDecoder(jwtProcessor);
			decoder.setJwtValidator(tokenValidator);
			return decoder.decode(signedJwt.serialize());
		}
		catch (JwtException ex) {
			String msg = ex.getMessage() != null ? ex.getMessage() : "OIDC ID token validation failed";
			boolean isNonceMismatch = (ex instanceof JwtValidationException jve
					&& jve.getErrors().stream().anyMatch(e -> "nonce_mismatch".equals(e.getErrorCode())))
					|| msg.contains("nonce");
			String reason = isNonceMismatch ? "nonce_mismatch" : "invalid_id_token";
			throw new FederatedAuthenticationException(reason, msg, ex);
		}
	}

	static OAuth2TokenValidator<Jwt> createIssuerValidator(String expectedIssuer) {
		String normalized = expectedIssuer != null ? expectedIssuer.trim() : "";
		while (normalized.endsWith("/")) {
			normalized = normalized.substring(0, normalized.length() - 1);
		}
		boolean isCommon = MICROSOFT_COMMON_ISSUER.equals(normalized);
		boolean isOrganizations = MICROSOFT_ORGANIZATIONS_ISSUER.equals(normalized);
		boolean isConsumers = MICROSOFT_CONSUMERS_ISSUER.equals(normalized);
		if (!isCommon && !isOrganizations && !isConsumers) {
			return new JwtIssuerValidator(expectedIssuer);
		}
		return jwt -> {
			String tid = jwt.getClaimAsString("tid");
			if (tid == null || tid.isBlank() || !UUID_PATTERN.matcher(tid).matches()) {
				return OAuth2TokenValidatorResult.failure(
						new OAuth2Error("invalid_id_token", "Microsoft ID token missing or invalid tid claim", null));
			}
			boolean isConsumerTenant = MICROSOFT_CONSUMER_TENANT_ID.equalsIgnoreCase(tid);
			if (isConsumers && !isConsumerTenant) {
				return OAuth2TokenValidatorResult.failure(
						new OAuth2Error("invalid_id_token", "Microsoft consumers endpoint requires personal consumer tenant", null));
			}
			if (isOrganizations && isConsumerTenant) {
				return OAuth2TokenValidatorResult.failure(
						new OAuth2Error("invalid_id_token", "Microsoft organizations endpoint rejects personal consumer tenant", null));
			}
			String expectedTenantIssuer = MICROSOFT_ISSUER_PREFIX + tid + MICROSOFT_ISSUER_SUFFIX;
			String actualIssuer = jwt.getClaimAsString("iss");
			if (!expectedTenantIssuer.equals(actualIssuer)) {
				return OAuth2TokenValidatorResult.failure(
						new OAuth2Error("invalid_id_token", "Microsoft ID token issuer does not match tid claim", null));
			}
			return OAuth2TokenValidatorResult.success();
		};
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

		Map<String, String> headers = new LinkedHashMap<>();
		headers.put("Accept", "application/json");
		headers.put("Content-Type", "application/x-www-form-urlencoded");
		headers.put("User-Agent", USER_AGENT);

		if (provider.preset().useBasicAuthForTokenExchange()) {
			String basicCredentials = Base64.getEncoder().encodeToString(
					(provider.clientId() + ":" + clientSecret).getBytes(StandardCharsets.UTF_8)
			);
			headers.put("Authorization", "Basic " + basicCredentials);
		}
		else {
			params.put("client_secret", clientSecret);
		}

		PinnedOutboundHttpClient.OutboundHttpRequest request = new PinnedOutboundHttpClient.OutboundHttpRequest(
				tokenUri,
				"Token URI",
				OutboundUrlValidator.DEFAULT_MAX_URL_LENGTH,
				"POST",
				headers,
				encodeForm(params).getBytes(StandardCharsets.UTF_8),
				this.connectTimeout,
				this.requestTimeout,
				this.bodyReadTimeout,
				this.maxResponseBytes,
				false,
				false
		);

		PinnedOutboundHttpClient.OutboundHttpResponse response = executeOutbound(request, "token_exchange_failed");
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
		PinnedOutboundHttpClient.OutboundHttpRequest request = new PinnedOutboundHttpClient.OutboundHttpRequest(
				emailsEndpoint,
				"Emails endpoint",
				OutboundUrlValidator.DEFAULT_MAX_URL_LENGTH,
				"GET",
				Map.of(
						"Accept", acceptHeader,
						"Authorization", "Bearer " + accessToken,
						"User-Agent", USER_AGENT
				),
				null,
				this.connectTimeout,
				this.requestTimeout,
				this.bodyReadTimeout,
				this.maxResponseBytes,
				false,
				false
		);
		PinnedOutboundHttpClient.OutboundHttpResponse response = executeOutbound(request, "userinfo_failed");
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

	private JsonNode sendBearerGetJson(String endpoint, String acceptHeader, String accessToken, String errorReason) {
		PinnedOutboundHttpClient.OutboundHttpRequest request = new PinnedOutboundHttpClient.OutboundHttpRequest(
				endpoint,
				"UserInfo URI",
				OutboundUrlValidator.DEFAULT_MAX_URL_LENGTH,
				"GET",
				Map.of(
						"Accept", acceptHeader,
						"Authorization", "Bearer " + accessToken,
						"User-Agent", USER_AGENT
				),
				null,
				this.connectTimeout,
				this.requestTimeout,
				this.bodyReadTimeout,
				this.maxResponseBytes,
				false,
				false
		);
		PinnedOutboundHttpClient.OutboundHttpResponse response = executeOutbound(request, errorReason);
		if (response.statusCode() < 200 || response.statusCode() >= 300) {
			throw new FederatedAuthenticationException(
					errorReason,
					"UserInfo endpoint returned HTTP " + response.statusCode()
			);
		}
		return parseJson(response.body(), errorReason);
	}

	private PinnedOutboundHttpClient.OutboundHttpResponse executeOutbound(
			PinnedOutboundHttpClient.OutboundHttpRequest request,
			String errorReason
	) {
		try {
			return this.outboundClient.execute(request);
		}
		catch (PinnedOutboundHttpClient.OutboundHttpException ex) {
			throw new FederatedAuthenticationException(errorReason, ex.getMessage(), ex);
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

	private record CachedJwkSet(JWKSet jwkSet, Instant fetchedAt) {
	}

	private record ResolvedEmail(String email, boolean verified) {
	}

}
