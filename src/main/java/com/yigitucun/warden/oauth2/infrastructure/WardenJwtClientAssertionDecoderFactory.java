package com.yigitucun.warden.oauth2.infrastructure;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.yigitucun.warden.client.application.ClientJwkSetUrlValidator;
import com.yigitucun.warden.client.application.ClientJwkSetUrlValidator.ResolvedJwkSetTarget;
import com.yigitucun.warden.client.application.OAuth2ClientCredentialService;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2ClientCredential;
import com.yigitucun.warden.realm.application.RealmContext;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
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
	private static final int MAX_REMOTE_JWKS_BYTES = 262_144; // 256 KiB

	private final OAuth2ClientCredentialService credentialService;
	private final ClientJwkSetUrlValidator jwkSetUrlValidator;
	private final WardenJwtAssertionReplayCache replayCache;
	private final HttpClient httpClient;
	private final Cache<String, JWKSet> remoteJwksCache = Caffeine.newBuilder()
			.maximumSize(500)
			.expireAfterWrite(REMOTE_JWKS_CACHE_TTL)
			.build();

	public WardenJwtClientAssertionDecoderFactory(
			OAuth2ClientCredentialService credentialService,
			WardenJwtAssertionReplayCache replayCache
	) {
		this(credentialService, new ClientJwkSetUrlValidator(), replayCache, null);
	}

	WardenJwtClientAssertionDecoderFactory(
			OAuth2ClientCredentialService credentialService,
			ClientJwkSetUrlValidator jwkSetUrlValidator,
			WardenJwtAssertionReplayCache replayCache,
			HttpClient httpClient
	) {
		this.credentialService = credentialService;
		this.jwkSetUrlValidator = jwkSetUrlValidator;
		this.replayCache = replayCache;
		this.httpClient = httpClient;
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
				JWKSet remoteSet = fetchRemoteJwkSet(jwkSetUrl);
				return jwkSelector.select(remoteSet);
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
			if (StringUtils.hasText(jti)
					&& !this.replayCache.markIfUnused(realmId, registeredClient.getClientId(), jti, jwt.getExpiresAt())) {
				return OAuth2TokenValidatorResult.failure(new OAuth2Error(
						OAuth2ErrorCodes.INVALID_CLIENT,
						"Client assertion jti has already been used",
						ERROR_URI
				));
			}
			return OAuth2TokenValidatorResult.success();
		};
		decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(defaultValidator, replayValidator));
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

	private JWKSet fetchRemoteJwkSet(String rawUrl) throws KeySourceException {
		JWKSet cached = this.remoteJwksCache.getIfPresent(rawUrl);
		if (cached != null) {
			return cached;
		}
		ResolvedJwkSetTarget target;
		try {
			target = this.jwkSetUrlValidator.validateAndResolveTarget(rawUrl);
		}
		catch (IllegalArgumentException ex) {
			throw new KeySourceException("Blocked jwk_set_url: " + ex.getMessage(), ex);
		}
		try {
			String body = this.httpClient != null
					? fetchWithHttpClient(target.uri())
					: fetchPinned(target);
			JWKSet jwkSet = JWKSet.parse(body).toPublicJWKSet();
			this.remoteJwksCache.put(rawUrl, jwkSet);
			return jwkSet;
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			throw new KeySourceException("Interrupted while fetching remote jwk_set_url", ex);
		}
		catch (IOException | ParseException ex) {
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

	private static String fetchPinned(ResolvedJwkSetTarget target) throws IOException, KeySourceException {
		URI uri = target.uri();
		if (!"https".equalsIgnoreCase(uri.getScheme())) {
			throw new KeySourceException("Remote jwk_set_url must use https:// scheme");
		}
		String expectedHost = uri.getHost();
		int connectTimeoutMs = (int) CONNECT_TIMEOUT.toMillis();
		int readTimeoutMs = (int) REQUEST_TIMEOUT.toMillis();
		SSLSocketFactory defaultSslFactory = HttpsURLConnection.getDefaultSSLSocketFactory();
		IOException lastIoException = null;

		for (InetAddress pinnedAddress : target.addresses()) {
			HttpURLConnection conn = null;
			try {
				conn = (HttpURLConnection) uri.toURL().openConnection(Proxy.NO_PROXY);
				conn.setInstanceFollowRedirects(false);
				conn.setConnectTimeout(connectTimeoutMs);
				conn.setReadTimeout(readTimeoutMs);
				conn.setRequestMethod("GET");
				conn.setRequestProperty("Accept", "application/jwk-set+json, application/json");
				conn.setRequestProperty("User-Agent", "Warden-JWKS/1.0");
				if (conn instanceof HttpsURLConnection httpsConn) {
					httpsConn.setSSLSocketFactory(new PinnedAddressSslSocketFactory(
							defaultSslFactory, pinnedAddress, expectedHost, connectTimeoutMs));
				}
				else {
					throw new KeySourceException("Remote jwk_set_url did not resolve to an HTTPS connection");
				}

				int status = conn.getResponseCode();
				if (status < 200 || status >= 300) {
					try (InputStream err = conn.getErrorStream()) {
						// Drain error stream cleanly without following redirects
						if (err != null) {
							byte[] buf = new byte[512];
							while (err.read(buf) != -1) {
								// discard
							}
						}
					}
					catch (IOException ignored) {
						// ignore error stream read errors
					}
					throw new KeySourceException("Remote jwk_set_url returned HTTP " + status);
				}
				try (InputStream in = conn.getInputStream()) {
					return readCapped(in);
				}
			}
			catch (IOException ex) {
				lastIoException = ex;
			}
			finally {
				if (conn != null) {
					conn.disconnect();
				}
			}
		}
		throw lastIoException != null ? lastIoException : new IOException("No valid IP addresses available for remote jwk_set_url");
	}

	private static final class PinnedAddressSslSocketFactory extends SSLSocketFactory {

		private final SSLSocketFactory delegate;
		private final InetAddress pinnedAddress;
		private final String expectedHost;
		private final int connectTimeoutMs;

		private PinnedAddressSslSocketFactory(
				SSLSocketFactory delegate,
				InetAddress pinnedAddress,
				String expectedHost,
				int connectTimeoutMs
		) {
			this.delegate = delegate;
			this.pinnedAddress = pinnedAddress;
			this.expectedHost = expectedHost;
			this.connectTimeoutMs = connectTimeoutMs;
		}

		@Override
		public String[] getDefaultCipherSuites() {
			return this.delegate.getDefaultCipherSuites();
		}

		@Override
		public String[] getSupportedCipherSuites() {
			return this.delegate.getSupportedCipherSuites();
		}

		@Override
		public Socket createSocket() throws IOException {
			return new Socket();
		}

		@Override
		public Socket createSocket(Socket s, String host, int port, boolean autoClose) throws IOException {
			Socket wrapped = this.delegate.createSocket(s, this.expectedHost, port, autoClose);
			enableHttpsEndpointVerification(wrapped);
			return wrapped;
		}

		@Override
		public Socket createSocket(String host, int port) throws IOException {
			return connectPinned(port);
		}

		@Override
		public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
			return connectPinned(port);
		}

		@Override
		public Socket createSocket(InetAddress host, int port) throws IOException {
			return connectPinned(port);
		}

		@Override
		public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort) throws IOException {
			return connectPinned(port);
		}

		private Socket connectPinned(int port) throws IOException {
			Socket rawSocket = new Socket();
			try {
				rawSocket.connect(new InetSocketAddress(this.pinnedAddress, port), this.connectTimeoutMs);
				Socket sslSocket = this.delegate.createSocket(rawSocket, this.expectedHost, port, true);
				enableHttpsEndpointVerification(sslSocket);
				return sslSocket;
			}
			catch (IOException | RuntimeException ex) {
				try {
					rawSocket.close();
				}
				catch (IOException suppressed) {
					ex.addSuppressed(suppressed);
				}
				throw ex;
			}
		}

		private static void enableHttpsEndpointVerification(Socket socket) {
			if (socket instanceof SSLSocket sslSocket) {
				SSLParameters params = sslSocket.getSSLParameters();
				params.setEndpointIdentificationAlgorithm("HTTPS");
				sslSocket.setSSLParameters(params);
			}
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

	private static OAuth2AuthenticationException invalidClient(String description) {
		return new OAuth2AuthenticationException(new OAuth2Error(
				OAuth2ErrorCodes.INVALID_CLIENT,
				description,
				ERROR_URI
		));
	}

}
