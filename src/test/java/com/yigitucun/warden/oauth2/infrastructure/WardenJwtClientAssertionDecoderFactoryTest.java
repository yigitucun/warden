package com.yigitucun.warden.oauth2.infrastructure;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import com.yigitucun.warden.client.application.ClientJwkSetUrlValidator;
import com.yigitucun.warden.client.application.OAuth2ClientCredentialService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContext;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class WardenJwtClientAssertionDecoderFactoryTest {

	private static final String TEST_ISSUER = "https://auth.example.com";

	private HttpServer server;
	private String jwksUrl;
	private final AtomicInteger fetchCount = new AtomicInteger();
	private final AtomicInteger responseStatus = new AtomicInteger(200);
	private final AtomicReference<String> jwksBody = new AtomicReference<>("{}");

	@BeforeEach
	void setUp() throws IOException {
		this.fetchCount.set(0);
		this.responseStatus.set(200);
		this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		this.server.createContext("/jwks.json", exchange -> {
			this.fetchCount.incrementAndGet();
			int status = this.responseStatus.get();
			byte[] body = status == 200
					? this.jwksBody.get().getBytes(StandardCharsets.UTF_8)
					: "error".getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(status, body.length);
			try (OutputStream os = exchange.getResponseBody()) {
				os.write(body);
			}
		});
		this.server.start();
		this.jwksUrl = "http://127.0.0.1:" + this.server.getAddress().getPort() + "/jwks.json";

		AuthorizationServerContext authServerContext = mock(AuthorizationServerContext.class);
		when(authServerContext.getIssuer()).thenReturn(TEST_ISSUER);
		when(authServerContext.getAuthorizationServerSettings())
				.thenReturn(AuthorizationServerSettings.builder().build());
		AuthorizationServerContextHolder.setContext(authServerContext);
	}

	@AfterEach
	void tearDown() {
		AuthorizationServerContextHolder.resetContext();
		if (this.server != null) {
			this.server.stop(0);
		}
	}

	@Test
	void refreshesRemoteJwksOnUnknownKidOnlyAfterCooldownAndSuppressesWithinCooldown() throws Exception {
		RSAKey key1 = generateRsaKey("kid-1");
		RSAKey key2 = generateRsaKey("kid-2");
		RSAKey key3 = generateRsaKey("kid-3");

		this.jwksBody.set(new JWKSet(List.of(key1.toPublicJWK())).toString());

		UUID realmId = UUID.randomUUID();
		UUID clientUuid = UUID.randomUUID();
		Realm realm = mock(Realm.class);
		when(realm.id()).thenReturn(realmId);

		OAuth2ClientCredentialService credentialService = mock(OAuth2ClientCredentialService.class);
		when(credentialService.findActivePublicJwks(realmId, clientUuid)).thenReturn(List.of());

		WardenJwtAssertionReplayCache replayCache = mock(WardenJwtAssertionReplayCache.class);
		when(replayCache.markIfUnused(any(), any(), any(), any())).thenReturn(true);

		Instant t0 = Instant.now();
		MutableClock clock = new MutableClock(t0);
		WardenJwtClientAssertionDecoderFactory factory = new WardenJwtClientAssertionDecoderFactory(
				credentialService,
				new ClientJwkSetUrlValidator(true),
				replayCache,
				HttpClient.newHttpClient(),
				clock
		);

		RegisteredClient client = RegisteredClient.withId(clientUuid.toString())
				.clientId("remote-jwks-client")
				.clientAuthenticationMethod(ClientAuthenticationMethod.PRIVATE_KEY_JWT)
				.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
				.clientSettings(ClientSettings.builder()
						.jwkSetUrl(this.jwksUrl)
						.tokenEndpointAuthenticationSigningAlgorithm(SignatureAlgorithm.RS256)
						.build())
				.build();

		JwtDecoder decoder = RealmContext.callWith(realm, () -> factory.createDecoder(client));

		// 1. Initial fetch loads kid-1 and caches it
		decoder.decode(signAssertion(key1, "remote-jwks-client", "jti-1", t0.plusSeconds(120)));
		assertThat(this.fetchCount.get()).isEqualTo(1);

		// Repeated decode with known kid-1 reuses cache
		decoder.decode(signAssertion(key1, "remote-jwks-client", "jti-2", t0.plusSeconds(120)));
		assertThat(this.fetchCount.get()).isEqualTo(1);

		// 2. Rotate remote JWKS to include kid-2; within 30s cooldown, refresh is suppressed
		this.jwksBody.set(new JWKSet(List.of(key1.toPublicJWK(), key2.toPublicJWK())).toString());
		clock.set(t0.plusSeconds(10));
		assertThatThrownBy(() -> decoder.decode(signAssertion(key2, "remote-jwks-client", "jti-3", t0.plusSeconds(120))))
				.isInstanceOf(JwtException.class);
		assertThat(this.fetchCount.get()).isEqualTo(1);

		// 3. Past 30s cooldown, unknown kid-2 triggers refresh and succeeds
		clock.set(t0.plusSeconds(31));
		decoder.decode(signAssertion(key2, "remote-jwks-client", "jti-4", t0.plusSeconds(120)));
		assertThat(this.fetchCount.get()).isEqualTo(2);

		// 4. Failed cooldown-triggered refresh bumps timestamp so retries are suppressed for another 30s
		this.responseStatus.set(500);
		clock.set(t0.plusSeconds(62));
		assertThatThrownBy(() -> decoder.decode(signAssertion(key3, "remote-jwks-client", "jti-5", t0.plusSeconds(120))))
				.isInstanceOf(JwtException.class);
		assertThat(this.fetchCount.get()).isEqualTo(3);

		clock.set(t0.plusSeconds(75));
		assertThatThrownBy(() -> decoder.decode(signAssertion(key3, "remote-jwks-client", "jti-6", t0.plusSeconds(120))))
				.isInstanceOf(JwtException.class);
		assertThat(this.fetchCount.get()).isEqualTo(3);
	}

	private static RSAKey generateRsaKey(String kid) throws Exception {
		KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
		kpg.initialize(2048);
		KeyPair kp = kpg.generateKeyPair();
		return new RSAKey.Builder((RSAPublicKey) kp.getPublic())
				.privateKey((RSAPrivateKey) kp.getPrivate())
				.keyID(kid)
				.build();
	}

	private static String signAssertion(RSAKey key, String clientId, String jti, Instant expiresAt) throws Exception {
		SignedJWT jwt = new SignedJWT(
				new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(),
				new JWTClaimsSet.Builder()
						.issuer(clientId)
						.subject(clientId)
						.audience(TEST_ISSUER)
						.jwtID(jti)
						.issueTime(new Date())
						.expirationTime(Date.from(expiresAt))
						.build()
		);
		jwt.sign(new RSASSASigner(key));
		return jwt.serialize();
	}

	private static final class MutableClock extends Clock {

		private final AtomicReference<Instant> current;

		private MutableClock(Instant initial) {
			this.current = new AtomicReference<>(initial);
		}

		void set(Instant instant) {
			this.current.set(instant);
		}

		@Override
		public ZoneId getZone() {
			return ZoneOffset.UTC;
		}

		@Override
		public Clock withZone(ZoneId zone) {
			return this;
		}

		@Override
		public Instant instant() {
			return this.current.get();
		}

	}

}
