package com.yigitucun.warden.idp.infrastructure;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import com.yigitucun.warden.outbound.OutboundUrlValidator;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.Executors;

import com.sun.net.httpserver.HttpServer;
import com.yigitucun.warden.idp.application.ExternalUserProfile;
import com.yigitucun.warden.idp.application.FederatedAuthenticationException;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderProtocol;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import com.yigitucun.warden.jwk.application.Ed25519JcaSupport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class HttpExternalOAuthClientTest {

	private HttpServer server;
	private String baseUrl;

	@BeforeEach
	void setUp() throws IOException {
		this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		this.server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
		this.baseUrl = "http://127.0.0.1:" + this.server.getAddress().getPort();

		this.server.createContext("/token-ok", exchange -> {
			exchange.getRequestBody().readAllBytes();
			byte[] body = "{\"access_token\":\"tok-123\"}".getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(200, body.length);
			try (OutputStream os = exchange.getResponseBody()) {
				os.write(body);
			}
		});

		this.server.createContext("/userinfo-ok", exchange -> {
			byte[] body = "{\"sub\":\"ext-1\",\"email\":\"alice@idp.test\",\"email_verified\":true,\"name\":\"Alice Smith\"}"
					.getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(200, body.length);
			try (OutputStream os = exchange.getResponseBody()) {
				os.write(body);
			}
		});

		this.server.createContext("/token-oversized-content-length", exchange -> {
			exchange.getRequestBody().readAllBytes();
			byte[] huge = ("{\"access_token\":\"" + "a".repeat(2048) + "\"}").getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(200, huge.length);
			try (OutputStream os = exchange.getResponseBody()) {
				os.write(huge);
			}
		});

		this.server.createContext("/token-oversized-chunked", exchange -> {
			exchange.getRequestBody().readAllBytes();
			byte[] huge = ("{\"access_token\":\"" + "b".repeat(2048) + "\"}").getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			// 0 => chunked transfer encoding without Content-Length header
			exchange.sendResponseHeaders(200, 0);
			try (OutputStream os = exchange.getResponseBody()) {
				os.write(huge);
			}
		});

		this.server.createContext("/token-slowloris", exchange -> {
			exchange.getRequestBody().readAllBytes();
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(200, 0);
			try (OutputStream os = exchange.getResponseBody()) {
				os.write("{\"access_token\":\"".getBytes(StandardCharsets.UTF_8));
				os.flush();
				try {
					Thread.sleep(10_000);
				}
				catch (InterruptedException ignored) {
					Thread.currentThread().interrupt();
				}
			}
			catch (IOException ignored) {
			}
		});

		this.server.start();
	}

	@AfterEach
	void tearDown() {
		if (this.server != null) {
			this.server.stop(0);
		}
	}

	@Test
	void allowsResponsesWithinSizeCap() {
		HttpExternalOAuthClient client = new HttpExternalOAuthClient(
				new OutboundUrlValidator(true),
				JsonMapper.builder().build(),
				512,
				Duration.ofSeconds(5),
				Duration.ofSeconds(5)
		);
		IdentityProvider provider = genericProvider("/token-ok", "/userinfo-ok");

		ExternalUserProfile profile = client.exchangeCodeForProfile(
				provider, "secret", "code-1", "http://localhost:8080/cb", null, null);

		assertThat(profile.externalUserId()).isEqualTo("ext-1");
		assertThat(profile.email()).isEqualTo("alice@idp.test");
		assertThat(profile.emailVerified()).isTrue();
	}

	@Test
	void rejectsOversizedResponsesWithAndWithoutContentLength() {
		HttpExternalOAuthClient client = new HttpExternalOAuthClient(
				new OutboundUrlValidator(true),
				JsonMapper.builder().build(),
				512,
				Duration.ofSeconds(5),
				Duration.ofSeconds(5)
		);

		assertThatThrownBy(() -> client.exchangeCodeForProfile(
				genericProvider("/token-oversized-content-length", "/userinfo-ok"),
				"secret", "code-1", "http://localhost:8080/cb", null, null))
				.isInstanceOf(FederatedAuthenticationException.class)
				.hasMessageContaining("exceeds maximum allowed size");

		assertThatThrownBy(() -> client.exchangeCodeForProfile(
				genericProvider("/token-oversized-chunked", "/userinfo-ok"),
				"secret", "code-1", "http://localhost:8080/cb", null, null))
				.isInstanceOf(FederatedAuthenticationException.class)
				.hasMessageContaining("exceeds maximum allowed size");
	}

	@Test
	void abortsSlowlorisResponseBodyWithinBodyReadDeadline() {
		HttpExternalOAuthClient client = new HttpExternalOAuthClient(
				new OutboundUrlValidator(true),
				JsonMapper.builder().build(),
				4096,
				Duration.ofSeconds(5),
				Duration.ofMillis(250)
		);

		long startMs = System.currentTimeMillis();
		assertThatThrownBy(() -> client.exchangeCodeForProfile(
				genericProvider("/token-slowloris", "/userinfo-ok"),
				"secret", "code-1", "http://localhost:8080/cb", null, null))
				.isInstanceOf(FederatedAuthenticationException.class)
				.hasMessageContaining("timed out");
		long elapsedMs = System.currentTimeMillis() - startMs;

		assertThat(elapsedMs).isLessThan(3_000L);
		assertThat(Thread.currentThread().isInterrupted()).isFalse();
	}

	@Test
	void oidcRejectsMissingOrUnsignedOrForgedIdTokenAndAcceptsValidSignedIdToken() throws Exception {
		java.security.KeyPairGenerator rsaKpg = java.security.KeyPairGenerator.getInstance("RSA");
		rsaKpg.initialize(2048);
		java.security.KeyPair validPair = rsaKpg.generateKeyPair();
		com.nimbusds.jose.jwk.RSAKey validKey = new com.nimbusds.jose.jwk.RSAKey.Builder(
				(java.security.interfaces.RSAPublicKey) validPair.getPublic())
				.privateKey((java.security.interfaces.RSAPrivateKey) validPair.getPrivate())
				.keyID("idp-rsa-1")
				.build();

		java.security.KeyPair roguePair = rsaKpg.generateKeyPair();
		com.nimbusds.jose.jwk.RSAKey rogueKey = new com.nimbusds.jose.jwk.RSAKey.Builder(
				(java.security.interfaces.RSAPublicKey) roguePair.getPublic())
				.privateKey((java.security.interfaces.RSAPrivateKey) roguePair.getPrivate())
				.keyID("idp-rsa-1")
				.build();

		String jwksJson = new com.nimbusds.jose.jwk.JWKSet(validKey.toPublicJWK()).toString();
		this.server.createContext("/jwks", exchange -> {
			byte[] body = jwksJson.getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(200, body.length);
			try (OutputStream os = exchange.getResponseBody()) {
				os.write(body);
			}
		});

		java.util.concurrent.atomic.AtomicReference<String> nextTokenResponse = new java.util.concurrent.atomic.AtomicReference<>();
		this.server.createContext("/oidc-token", exchange -> {
			exchange.getRequestBody().readAllBytes();
			byte[] body = nextTokenResponse.get().getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(200, body.length);
			try (OutputStream os = exchange.getResponseBody()) {
				os.write(body);
			}
		});

		IdentityProvider oidcProvider = new IdentityProvider(
				UUID.randomUUID(),
				UUID.randomUUID(),
				IdentityProviderType.OIDC,
				"oidc",
				IdentityProviderProtocol.OIDC,
				"corp-oidc",
				"Corp OIDC",
				true,
				"oidc-client-id",
				"enc-secret",
				this.baseUrl,
				this.baseUrl + "/authorize",
				this.baseUrl + "/oidc-token",
				this.baseUrl + "/userinfo-ok",
				this.baseUrl + "/jwks",
				"openid email profile",
				"sub",
				"email",
				"name",
				true,
				Instant.now(),
				Instant.now()
		);

		HttpExternalOAuthClient client = new HttpExternalOAuthClient(
				new OutboundUrlValidator(true),
				JsonMapper.builder().build(),
				4096,
				Duration.ofSeconds(5),
				Duration.ofSeconds(5)
		);
		Instant now = Instant.now();

		// 1. Missing id_token MUST be rejected for OIDC providers
		nextTokenResponse.set("{\"access_token\":\"tok-123\"}");
		assertThatThrownBy(() -> client.exchangeCodeForProfile(
				oidcProvider, "secret", "code-1", "http://localhost/cb", "nonce-1", null))
				.isInstanceOf(FederatedAuthenticationException.class);

		// 2. Unsigned PlainJWT (alg: none) MUST be rejected
		String plainJwt = new com.nimbusds.jwt.PlainJWT(new com.nimbusds.jwt.JWTClaimsSet.Builder()
				.issuer(this.baseUrl)
				.subject("ext-1")
				.audience("oidc-client-id")
				.claim("nonce", "nonce-1")
				.expirationTime(java.util.Date.from(now.plusSeconds(300)))
				.build()).serialize();
		nextTokenResponse.set("{\"access_token\":\"tok-123\",\"id_token\":\"" + plainJwt + "\"}");
		assertThatThrownBy(() -> client.exchangeCodeForProfile(
				oidcProvider, "secret", "code-1", "http://localhost/cb", "nonce-1", null))
				.isInstanceOf(FederatedAuthenticationException.class);

		// 3. Forged signature (signed with rogue key) MUST be rejected
		String rogueJwt = signOidcIdToken(rogueKey, this.baseUrl, "ext-1", "oidc-client-id", "nonce-1", now.plusSeconds(300), null);
		nextTokenResponse.set("{\"access_token\":\"tok-123\",\"id_token\":\"" + rogueJwt + "\"}");
		assertThatThrownBy(() -> client.exchangeCodeForProfile(
				oidcProvider, "secret", "code-1", "http://localhost/cb", "nonce-1", null))
				.isInstanceOf(FederatedAuthenticationException.class);

		// 4. Wrong issuer MUST be rejected
		String wrongIss = signOidcIdToken(validKey, "https://evil.example.com", "ext-1", "oidc-client-id", "nonce-1", now.plusSeconds(300), null);
		nextTokenResponse.set("{\"access_token\":\"tok-123\",\"id_token\":\"" + wrongIss + "\"}");
		assertThatThrownBy(() -> client.exchangeCodeForProfile(
				oidcProvider, "secret", "code-1", "http://localhost/cb", "nonce-1", null))
				.isInstanceOf(FederatedAuthenticationException.class);

		// 5. Wrong audience MUST be rejected
		String wrongAud = signOidcIdToken(validKey, this.baseUrl, "ext-1", "other-client", "nonce-1", now.plusSeconds(300), null);
		nextTokenResponse.set("{\"access_token\":\"tok-123\",\"id_token\":\"" + wrongAud + "\"}");
		assertThatThrownBy(() -> client.exchangeCodeForProfile(
				oidcProvider, "secret", "code-1", "http://localhost/cb", "nonce-1", null))
				.isInstanceOf(FederatedAuthenticationException.class);

		// 6. Expired token MUST be rejected
		String expired = signOidcIdToken(validKey, this.baseUrl, "ext-1", "oidc-client-id", "nonce-1", now.minusSeconds(300), null);
		nextTokenResponse.set("{\"access_token\":\"tok-123\",\"id_token\":\"" + expired + "\"}");
		assertThatThrownBy(() -> client.exchangeCodeForProfile(
				oidcProvider, "secret", "code-1", "http://localhost/cb", "nonce-1", null))
				.isInstanceOf(FederatedAuthenticationException.class);

		// 7. Mismatched sub (id_token sub != userinfo sub) MUST be rejected
		String wrongSub = signOidcIdToken(validKey, this.baseUrl, "victim-sub", "oidc-client-id", "nonce-1", now.plusSeconds(300), null);
		nextTokenResponse.set("{\"access_token\":\"tok-123\",\"id_token\":\"" + wrongSub + "\"}");
		assertThatThrownBy(() -> client.exchangeCodeForProfile(
				oidcProvider, "secret", "code-1", "http://localhost/cb", "nonce-1", null))
				.isInstanceOf(FederatedAuthenticationException.class);

		// 8. Valid signed id_token with matching iss, aud, exp, nonce, and sub succeeds
		String validJwt = signOidcIdToken(validKey, this.baseUrl, "ext-1", "oidc-client-id", "nonce-1", now.plusSeconds(300), null);
		nextTokenResponse.set("{\"access_token\":\"tok-123\",\"id_token\":\"" + validJwt + "\"}");
		ExternalUserProfile profile = client.exchangeCodeForProfile(
				oidcProvider, "secret", "code-1", "http://localhost/cb", "nonce-1", null);
		assertThat(profile.externalUserId()).isEqualTo("ext-1");
		assertThat(profile.email()).isEqualTo("alice@idp.test");
	}

	@Test
	void microsoftMultiTenantIssuerValidatorEnforcesTenantAndDynamicIssuerRules() {
		String consumerTid = "9188040d-6c67-4c5b-b112-36a304b66dad";
		String orgTid = "11111111-2222-3333-4444-555555555555";
		String otherTid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

		var commonValidator = HttpExternalOAuthClient.createIssuerValidator(
				"https://login.microsoftonline.com/common/v2.0");
		assertThat(commonValidator.validate(jwtWithIssuerAndTid(
				"https://login.microsoftonline.com/" + orgTid + "/v2.0", orgTid)).hasErrors()).isFalse();
		assertThat(commonValidator.validate(jwtWithIssuerAndTid(
				"https://login.microsoftonline.com/" + consumerTid + "/v2.0", consumerTid)).hasErrors()).isFalse();
		// Spoofed iss that does not match tid
		assertThat(commonValidator.validate(jwtWithIssuerAndTid(
				"https://login.microsoftonline.com/" + otherTid + "/v2.0", orgTid)).hasErrors()).isTrue();
		assertThat(commonValidator.validate(jwtWithIssuerAndTid(
				"https://evil.example.com/" + orgTid + "/v2.0", orgTid)).hasErrors()).isTrue();
		// Non-UUID tid
		assertThat(commonValidator.validate(jwtWithIssuerAndTid(
				"https://login.microsoftonline.com/not-a-uuid/v2.0", "not-a-uuid")).hasErrors()).isTrue();
		// Missing tid
		assertThat(commonValidator.validate(jwtWithIssuerAndTid(
				"https://login.microsoftonline.com/" + orgTid + "/v2.0", null)).hasErrors()).isTrue();

		// Trailing slash normalization
		var commonTrailingSlash = HttpExternalOAuthClient.createIssuerValidator(
				"https://login.microsoftonline.com/common/v2.0/");
		assertThat(commonTrailingSlash.validate(jwtWithIssuerAndTid(
				"https://login.microsoftonline.com/" + orgTid + "/v2.0", orgTid)).hasErrors()).isFalse();

		// /consumers/v2.0 accepts ONLY consumer tid
		var consumersValidator = HttpExternalOAuthClient.createIssuerValidator(
				"https://login.microsoftonline.com/consumers/v2.0");
		assertThat(consumersValidator.validate(jwtWithIssuerAndTid(
				"https://login.microsoftonline.com/" + consumerTid + "/v2.0", consumerTid)).hasErrors()).isFalse();
		assertThat(consumersValidator.validate(jwtWithIssuerAndTid(
				"https://login.microsoftonline.com/" + orgTid + "/v2.0", orgTid)).hasErrors()).isTrue();

		// /organizations/v2.0 rejects consumer tid
		var orgsValidator = HttpExternalOAuthClient.createIssuerValidator(
				"https://login.microsoftonline.com/organizations/v2.0");
		assertThat(orgsValidator.validate(jwtWithIssuerAndTid(
				"https://login.microsoftonline.com/" + consumerTid + "/v2.0", consumerTid)).hasErrors()).isTrue();
		assertThat(orgsValidator.validate(jwtWithIssuerAndTid(
				"https://login.microsoftonline.com/" + orgTid + "/v2.0", orgTid)).hasErrors()).isFalse();

		// Single-tenant Entra ID pins exact issuer
		String singleTenantIssuer = "https://login.microsoftonline.com/" + orgTid + "/v2.0";
		var singleTenantValidator = HttpExternalOAuthClient.createIssuerValidator(singleTenantIssuer);
		assertThat(singleTenantValidator.validate(jwtWithIssuerAndTid(singleTenantIssuer, orgTid)).hasErrors()).isFalse();
		assertThat(singleTenantValidator.validate(jwtWithIssuerAndTid(
				"https://login.microsoftonline.com/" + otherTid + "/v2.0", otherTid)).hasErrors()).isTrue();
	}

	@Test
	void oidcVerifiesEdDsaIdTokenAndMapsBadNonceAndTamperedSignatureAndWrongIssuer() throws Exception {
		com.nimbusds.jose.jwk.OctetKeyPair validEdKey = Ed25519JcaSupport.generateOctetKeyPair("idp-ed-1");
		com.nimbusds.jose.jwk.OctetKeyPair rogueEdKey = Ed25519JcaSupport.generateOctetKeyPair("idp-ed-1");

		String jwksJson = new com.nimbusds.jose.jwk.JWKSet(validEdKey.toPublicJWK()).toString();
		this.server.createContext("/eddsa-jwks", exchange -> {
			byte[] body = jwksJson.getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(200, body.length);
			try (OutputStream os = exchange.getResponseBody()) {
				os.write(body);
			}
		});

		java.util.concurrent.atomic.AtomicReference<String> nextTokenResponse = new java.util.concurrent.atomic.AtomicReference<>();
		this.server.createContext("/eddsa-token", exchange -> {
			exchange.getRequestBody().readAllBytes();
			byte[] body = nextTokenResponse.get().getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(200, body.length);
			try (OutputStream os = exchange.getResponseBody()) {
				os.write(body);
			}
		});

		IdentityProvider oidcProvider = new IdentityProvider(
				UUID.randomUUID(),
				UUID.randomUUID(),
				IdentityProviderType.OIDC,
				"oidc",
				IdentityProviderProtocol.OIDC,
				"eddsa-oidc",
				"EdDSA OIDC",
				true,
				"oidc-client-id",
				"enc-secret",
				this.baseUrl,
				this.baseUrl + "/authorize",
				this.baseUrl + "/eddsa-token",
				this.baseUrl + "/userinfo-ok",
				this.baseUrl + "/eddsa-jwks",
				"openid email profile",
				"sub",
				"email",
				"name",
				true,
				Instant.now(),
				Instant.now()
		);

		HttpExternalOAuthClient client = new HttpExternalOAuthClient(
				new OutboundUrlValidator(true),
				JsonMapper.builder().build(),
				4096,
				Duration.ofSeconds(5),
				Duration.ofSeconds(5)
		);
		Instant now = Instant.now();

		// 1. Valid EdDSA ID token succeeds
		String validJwt = signEdDsaIdToken(validEdKey, this.baseUrl, "ext-1", "oidc-client-id", "nonce-ed", now.plusSeconds(300));
		nextTokenResponse.set("{\"access_token\":\"tok-123\",\"id_token\":\"" + validJwt + "\"}");
		ExternalUserProfile profile = client.exchangeCodeForProfile(
				oidcProvider, "secret", "code-1", "http://localhost/cb", "nonce-ed", null);
		assertThat(profile.externalUserId()).isEqualTo("ext-1");

		// 2. Tampered / rogue Ed25519 signature rejected
		String rogueJwt = signEdDsaIdToken(rogueEdKey, this.baseUrl, "ext-1", "oidc-client-id", "nonce-ed", now.plusSeconds(300));
		nextTokenResponse.set("{\"access_token\":\"tok-123\",\"id_token\":\"" + rogueJwt + "\"}");
		assertThatThrownBy(() -> client.exchangeCodeForProfile(
				oidcProvider, "secret", "code-1", "http://localhost/cb", "nonce-ed", null))
				.isInstanceOf(FederatedAuthenticationException.class)
				.extracting(ex -> ((FederatedAuthenticationException) ex).getAuditReason())
				.isEqualTo("invalid_id_token");

		// 3. Bad nonce maps to nonce_mismatch even through EdDSA path
		nextTokenResponse.set("{\"access_token\":\"tok-123\",\"id_token\":\"" + validJwt + "\"}");
		assertThatThrownBy(() -> client.exchangeCodeForProfile(
				oidcProvider, "secret", "code-1", "http://localhost/cb", "different-nonce", null))
				.isInstanceOf(FederatedAuthenticationException.class)
				.extracting(ex -> ((FederatedAuthenticationException) ex).getAuditReason())
				.isEqualTo("nonce_mismatch");

		// 4. Wrong issuer rejected
		String wrongIssJwt = signEdDsaIdToken(validEdKey, "https://evil.example.com", "ext-1", "oidc-client-id", "nonce-ed", now.plusSeconds(300));
		nextTokenResponse.set("{\"access_token\":\"tok-123\",\"id_token\":\"" + wrongIssJwt + "\"}");
		assertThatThrownBy(() -> client.exchangeCodeForProfile(
				oidcProvider, "secret", "code-1", "http://localhost/cb", "nonce-ed", null))
				.isInstanceOf(FederatedAuthenticationException.class)
				.extracting(ex -> ((FederatedAuthenticationException) ex).getAuditReason())
				.isEqualTo("invalid_id_token");
	}

	private static org.springframework.security.oauth2.jwt.Jwt jwtWithIssuerAndTid(String issuer, String tid) {
		Instant now = Instant.now();
		var builder = org.springframework.security.oauth2.jwt.Jwt.withTokenValue("tok")
				.header("alg", "RS256")
				.subject("ext-1")
				.claim("iss", issuer)
				.issuedAt(now)
				.expiresAt(now.plusSeconds(300));
		if (tid != null) {
			builder.claim("tid", tid);
		}
		return builder.build();
	}

	private static String signEdDsaIdToken(
			com.nimbusds.jose.jwk.OctetKeyPair key,
			String issuer,
			String subject,
			String audience,
			String nonce,
			Instant expiresAt
	) throws Exception {
		com.nimbusds.jose.JWSHeader header = new com.nimbusds.jose.JWSHeader.Builder(com.nimbusds.jose.JWSAlgorithm.EdDSA)
				.keyID(key.getKeyID())
				.build();
		com.nimbusds.jwt.JWTClaimsSet claims = new com.nimbusds.jwt.JWTClaimsSet.Builder()
				.issuer(issuer)
				.subject(subject)
				.audience(audience)
				.claim("nonce", nonce)
				.issueTime(new java.util.Date())
				.expirationTime(java.util.Date.from(expiresAt))
				.build();
		com.nimbusds.jose.util.Base64URL headerPart = header.toBase64URL();
		com.nimbusds.jose.util.Base64URL payloadPart = new com.nimbusds.jose.Payload(claims.toJSONObject()).toBase64URL();
		byte[] signingInput = (headerPart.toString() + "." + payloadPart.toString())
				.getBytes(StandardCharsets.US_ASCII);
		byte[] signature = Ed25519JcaSupport.sign(key, signingInput);
		return headerPart + "." + payloadPart + "." + com.nimbusds.jose.util.Base64URL.encode(signature);
	}

	private static String signOidcIdToken(
			com.nimbusds.jose.jwk.RSAKey key,
			String issuer,
			String subject,
			String audience,
			String nonce,
			Instant expiresAt,
			String azp
	) throws Exception {
		com.nimbusds.jwt.JWTClaimsSet.Builder builder = new com.nimbusds.jwt.JWTClaimsSet.Builder()
				.issuer(issuer)
				.subject(subject)
				.audience(audience)
				.claim("nonce", nonce)
				.issueTime(new java.util.Date())
				.expirationTime(java.util.Date.from(expiresAt));
		if (azp != null) {
			builder.claim("azp", azp);
		}
		com.nimbusds.jwt.SignedJWT jwt = new com.nimbusds.jwt.SignedJWT(
				new com.nimbusds.jose.JWSHeader.Builder(com.nimbusds.jose.JWSAlgorithm.RS256)
						.keyID(key.getKeyID())
						.build(),
				builder.build()
		);
		jwt.sign(new com.nimbusds.jose.crypto.RSASSASigner(key));
		return jwt.serialize();
	}

	private IdentityProvider genericProvider(String tokenPath, String userInfoPath) {
		Instant now = Instant.now();
		return new IdentityProvider(
				UUID.randomUUID(),
				UUID.randomUUID(),
				IdentityProviderType.OAUTH2,
				"oauth2",
				IdentityProviderProtocol.OAUTH2,
				"custom-oauth",
				"Custom OAuth",
				true,
				"client-id",
				"enc-secret",
				null,
				this.baseUrl + "/authorize",
				this.baseUrl + tokenPath,
				this.baseUrl + userInfoPath,
				null,
				"openid email profile",
				"sub",
				"email",
				"name",
				true,
				now,
				now
		);
	}

}
