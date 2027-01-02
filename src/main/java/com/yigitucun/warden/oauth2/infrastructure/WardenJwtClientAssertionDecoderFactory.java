package com.yigitucun.warden.oauth2.infrastructure;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.yigitucun.warden.client.application.ClientJwkSetUrlValidator;
import com.yigitucun.warden.client.application.ClientJwkSetUrlValidator.ResolvedJwkSetTarget;
import com.yigitucun.warden.client.application.OAuth2ClientCredentialService;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2ClientCredential;
import com.yigitucun.warden.outbound.OutboundUrlValidator;
import com.yigitucun.warden.outbound.PinnedOutboundHttpClient;
import com.yigitucun.warden.realm.application.RealmContext;
import org.jspecify.annotations.Nullable;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.JwsAlgorithm;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoderFactory;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.authentication.JwtClientAssertionDecoderFactory;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.util.StringUtils;

/**
 * Custom {@link JwtDecoderFactory} for RFC 7523 {@code private_key_jwt} client
 * authentication that supports:
 * <ul>
 *     <li>Inline public RSA/EC JWKs stored in {@code oauth2_client_credentials}</li>
 *     <li>SSRF-hardened HTTPS {@code jwk_set_url} fetching with short timeouts and caching</li>
 *     <li>Strict asymmetric JWS algorithm allowlisting (no {@code none} or HMAC confusion)</li>
 *     <li>{@code jti} replay protection via {@link WardenJwtAssertionReplayCache}</li>
 * </ul>
 */
public final class WardenJwtClientAssertionDecoderFactory implements JwtDecoderFactory<RegisteredClient> {

	private static final String ERROR_URI = "https://datatracker.ietf.org/doc/html/rfc7523#section-3";
	private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
	private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(5);
	private static final Duration REMOTE_JWKS_CACHE_TTL = Duration.ofMinutes(5);
	static final Duration REMOTE_JWKS_REFRESH_COOLDOWN = Duration.ofSeconds(30);
	private static final int MAX_REMOTE_JWKS_BYTES = 262_144; // 256 KiB

	private final OAuth2ClientCredentialService credentialService;
	private final ClientJwkSetUrlValidator jwkSetUrlValidator;
	private final WardenJwtAssertionReplayCache replayCache;
	private final HttpClient httpClient;
	private final Clock clock;
	private final Cache<String, CachedJwkSet> remoteJwksCache = Caffeine.newBuilder()
			.maximumSize(500)
			.expireAfterWrite(REMOTE_JWKS_CACHE_TTL)
			.build();

	public WardenJwtClientAssertionDecoderFactory(
			OAuth2ClientCredentialService credentialService,
			WardenJwtAssertionReplayCache replayCache
	) {
		this(credentialService, new ClientJwkSetUrlValidator(), replayCache, null, Clock.systemUTC());
	}

	WardenJwtClientAssertionDecoderFactory(
			OAuth2ClientCredentialService credentialService,
			ClientJwkSetUrlValidator jwkSetUrlValidator,
			WardenJwtAssertionReplayCache replayCache,
			HttpClient httpClient
	) {
		this(credentialService, jwkSetUrlValidator, replayCache, httpClient, Clock.systemUTC());
	}

	WardenJwtClientAssertionDecoderFactory(
			OAuth2ClientCredentialService credentialService,
			ClientJwkSetUrlValidator jwkSetUrlValidator,
			WardenJwtAssertionReplayCache replayCache,
			HttpClient httpClient,
			Clock clock
	) {
		this.credentialService = credentialService;
		this.jwkSetUrlValidator = jwkSetUrlValidator;
		this.replayCache = replayCache;
		this.httpClient = httpClient;
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
	}

	@Override
	public JwtDecoder createDecoder(RegisteredClient registeredClient) {
		JwsAlgorithm configuredAlg = registeredClient.getClientSettings()
				.getTokenEndpointAuthenticationSigningAlgorithm();
		if (!(configuredAlg instanceof SignatureAlgorithm signatureAlgorithm)
				|| !OAuth2ClientService.SUPPORTED_SIGNING_ALGORITHMS.contains(signatureAlgorithm.getName())) {
			throw invalidClient("Unsupported or non-asymmetric client assertion signing algorithm");
		}

		UUID realmId = RealmContext.current().id();
		UUID clientUuid = parseUuid(registeredClient.getId());
		List<JWK> inlineKeys = loadActiveInlineJwks(realmId, clientUuid);
		String jwkSetUrl = registeredClient.getClientSettings().getJwkSetUrl();

		if (inlineKeys.isEmpty() && !StringUtils.hasText(jwkSetUrl)) {
			throw invalidClient("No active public JWKs or jwk_set_url configured for client");
		}

		JWKSet inlineJwkSet = inlineKeys.isEmpty() ? null : new JWKSet(inlineKeys);
		JWKSource<SecurityContext> jwkSource = (jwkSelector, securityContext) -> {
			if (inlineJwkSet != null) {
				List<JWK> matched = jwkSelector.select(inlineJwkSet);
				if (!matched.isEmpty()) {
					return matched;
				}
			}
			if (StringUtils.hasText(jwkSetUrl)) {
				return selectRemoteJwks(jwkSetUrl, jwkSelector);
			}
			return List.of();
		};

		NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSource(jwkSource)
				.jwsAlgorithm(signatureAlgorithm)
				.build();

		OAuth2TokenValidator<Jwt> defaultValidator =
				JwtClientAssertionDecoderFactory.DEFAULT_JWT_VALIDATOR_FACTORY.apply(registeredClient);
		OAuth2TokenValidator<Jwt> replayValidator = jwt -> {
			String jti = jwt.getId();
			if (!StringUtils.hasText(jti)) {
				return OAuth2TokenValidatorResult.failure(new OAuth2Error(
						OAuth2ErrorCodes.INVALID_CLIENT,
						"Client assertion must include a non-empty jti claim",
						ERROR_URI
				));
			}
			if (!this.replayCache.markIfUnused(realmId, registeredClient.getClientId(), jti, jwt.getExpiresAt())) {
				return OAuth2TokenValidatorResult.failure(new OAuth2Error(
						OAuth2ErrorCodes.INVALID_CLIENT,
						"Client assertion jti has already been used",
						ERROR_URI
				));
			}
			return OAuth2TokenValidatorResult.success();
		};
		decoder.setJwtValidator(jwt -> {
			OAuth2TokenValidatorResult defaultResult = defaultValidator.validate(jwt);
			if (defaultResult.hasErrors()) {
				return defaultResult;
			}
			return replayValidator.validate(jwt);
		});
		return decoder;
	}

	private List<JWK> loadActiveInlineJwks(UUID realmId, UUID clientUuid) {
		if (clientUuid == null) {
			return List.of();
		}
		List<OAuth2ClientCredential> active = this.credentialService.findActivePublicJwks(realmId, clientUuid);
		if (active.isEmpty()) {
			return List.of();
		}
		List<JWK> keys = new ArrayList<>(active.size());
		for (OAuth2ClientCredential credential : active) {
			try {
				JWK jwk = JWK.parse(credential.publicJwkJson());
				if (!jwk.isPrivate()) {
					keys.add(jwk.toPublicJWK());
				}
			}
			catch (ParseException ignored) {
				// Skip corrupted rows rather than failing all other valid keys
			}
		}
		return keys;
	}

	private List<JWK> selectRemoteJwks(String rawUrl, JWKSelector jwkSelector) throws KeySourceException {
		Instant now = Instant.now(this.clock);
		CachedJwkSet cached = this.remoteJwksCache.getIfPresent(rawUrl);
		if (cached != null) {
			List<JWK> matched = jwkSelector.select(cached.jwkSet());
			if (!matched.isEmpty()) {
				return matched;
			}
			if (cached.fetchedAt().plus(REMOTE_JWKS_REFRESH_COOLDOWN).isAfter(now)) {
				return List.of();
			}
		}
		JWKSet fresh = fetchRemoteJwkSet(rawUrl, cached, now);
		return jwkSelector.select(fresh);
	}

	private JWKSet fetchRemoteJwkSet(String rawUrl, @Nullable CachedJwkSet previous, Instant now)
			throws KeySourceException {
		ResolvedJwkSetTarget target;
		try {
			target = this.jwkSetUrlValidator.validateAndResolveTarget(rawUrl);
		}
		catch (IllegalArgumentException ex) {
			if (previous != null) {
				this.remoteJwksCache.put(rawUrl, new CachedJwkSet(previous.jwkSet(), now));
			}
			throw new KeySourceException("Blocked jwk_set_url: " + ex.getMessage(), ex);
		}
		try {
			String body = this.httpClient != null
					? fetchWithHttpClient(target.uri())
					: fetchPinned(target);
			JWKSet jwkSet = JWKSet.parse(body).toPublicJWKSet();
			this.remoteJwksCache.put(rawUrl, new CachedJwkSet(jwkSet, now));
			return jwkSet;
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			if (previous != null) {
				this.remoteJwksCache.put(rawUrl, new CachedJwkSet(previous.jwkSet(), now));
			}
			throw new KeySourceException("Interrupted while fetching remote jwk_set_url", ex);
		}
		catch (IOException | ParseException | KeySourceException ex) {
			if (previous != null) {
				this.remoteJwksCache.put(rawUrl, new CachedJwkSet(previous.jwkSet(), now));
			}
			if (ex instanceof KeySourceException kse) {
				throw kse;
			}
			throw new KeySourceException("Failed to fetch or parse remote jwk_set_url", ex);
		}
	}

	private String fetchWithHttpClient(URI validatedUri) throws IOException, InterruptedException, KeySourceException {
		HttpRequest request = HttpRequest.newBuilder(validatedUri)
				.timeout(REQUEST_TIMEOUT)
				.header("Accept", "application/jwk-set+json, application/json")
				.header("User-Agent", "Warden-JWKS/1.0")
				.GET()
				.build();
		HttpResponse<InputStream> response = this.httpClient.send(
				request, HttpResponse.BodyHandlers.ofInputStream());
		try (InputStream bodyStream = response.body()) {
			int status = response.statusCode();
			if (status < 200 || status >= 300) {
				throw new KeySourceException("Remote jwk_set_url returned HTTP " + status);
			}
			return readCapped(bodyStream);
		}
	}

	private static String fetchPinned(ResolvedJwkSetTarget target) throws KeySourceException {
		PinnedOutboundHttpClient pinnedClient = new PinnedOutboundHttpClient(new OutboundUrlValidator(false));
		PinnedOutboundHttpClient.OutboundHttpRequest req = new PinnedOutboundHttpClient.OutboundHttpRequest(
				target.uri().toString(),
				"jwk_set_url",
				OutboundUrlValidator.DEFAULT_MAX_URL_LENGTH,
				"GET",
				Map.of(
						"Accept", "application/jwk-set+json, application/json",
						"User-Agent", "Warden-JWKS/1.0"
				),
				null,
				CONNECT_TIMEOUT,
				REQUEST_TIMEOUT,
				REQUEST_TIMEOUT,
				MAX_REMOTE_JWKS_BYTES,
				false,
				false
		);
		try {
			PinnedOutboundHttpClient.OutboundHttpResponse response = pinnedClient.executeResolved(
					new OutboundUrlValidator.ResolvedTarget(target.uri(), target.addresses()),
					req
			);
			if (response.statusCode() < 200 || response.statusCode() >= 300) {
				throw new KeySourceException("Remote jwk_set_url returned HTTP " + response.statusCode());
			}
			return response.body();
		}
		catch (PinnedOutboundHttpClient.OutboundHttpException ex) {
			throw new KeySourceException("Failed to fetch remote jwk_set_url: " + ex.getMessage(), ex);
		}
	}

	private static String readCapped(InputStream stream) throws IOException {
		if (stream == null) {
			return "";
		}
		try (InputStream in = stream; ByteArrayOutputStream out = new ByteArrayOutputStream(2048)) {
			byte[] buffer = new byte[1024];
			int total = 0;
			int read;
			while ((read = in.read(buffer)) != -1) {
				total += read;
				if (total > MAX_REMOTE_JWKS_BYTES) {
					throw new IOException("Remote JWKS response exceeded maximum size");
				}
				out.write(buffer, 0, read);
			}
			return out.toString(StandardCharsets.UTF_8);
		}
	}

	private static UUID parseUuid(String value) {
		try {
			return UUID.fromString(value);
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
	}

	private record CachedJwkSet(JWKSet jwkSet, Instant fetchedAt) {
	}

	private static OAuth2AuthenticationException invalidClient(String description) {
		return new OAuth2AuthenticationException(new OAuth2Error(
				OAuth2ErrorCodes.INVALID_CLIENT,
				description,
				ERROR_URI
		));
	}

}
