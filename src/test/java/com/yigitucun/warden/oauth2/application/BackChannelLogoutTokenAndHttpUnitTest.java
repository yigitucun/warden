package com.yigitucun.warden.oauth2.application;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import com.sun.net.httpserver.HttpServer;
import com.yigitucun.warden.client.application.ClientBackChannelLogoutUriValidator;
import com.yigitucun.warden.oauth2.infrastructure.BackChannelLogoutHttpClient;
import com.yigitucun.warden.realm.domain.Realm;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class BackChannelLogoutTokenAndHttpUnitTest {

	private HttpServer httpServer;
	private int serverPort;
	private final List<String> capturedBodies = new CopyOnWriteArrayList<>();
	private final List<String> capturedContentTypes = new CopyOnWriteArrayList<>();
	private final List<String> capturedMethods = new CopyOnWriteArrayList<>();
	private final AtomicInteger statusToReturn = new AtomicInteger(200);
	private final AtomicInteger redirectTargetHits = new AtomicInteger(0);

	@BeforeEach
	void setUp() throws IOException {
		capturedBodies.clear();
		capturedContentTypes.clear();
		capturedMethods.clear();
		statusToReturn.set(200);
		redirectTargetHits.set(0);

		httpServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		serverPort = httpServer.getAddress().getPort();

		httpServer.createContext("/logout", exchange -> {
			capturedMethods.add(exchange.getRequestMethod());
			capturedContentTypes.add(exchange.getRequestHeaders().getFirst("Content-Type"));
			capturedBodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
			int code = statusToReturn.get();
			if (code == 204) {
				exchange.sendResponseHeaders(204, -1);
			}
			else {
				byte[] resp = ("status-" + code).getBytes(StandardCharsets.UTF_8);
				exchange.sendResponseHeaders(code, resp.length);
				exchange.getResponseBody().write(resp);
			}
			exchange.close();
		});

		httpServer.createContext("/redirect", exchange -> {
			exchange.getRequestBody().readAllBytes();
			exchange.getResponseHeaders().add("Location", "http://127.0.0.1:" + serverPort + "/internal");
			exchange.sendResponseHeaders(302, -1);
			exchange.close();
		});

		httpServer.createContext("/internal", exchange -> {
			redirectTargetHits.incrementAndGet();
			exchange.sendResponseHeaders(200, -1);
			exchange.close();
		});

		httpServer.start();
	}

	@AfterEach
	void tearDown() {
		if (httpServer != null) {
			httpServer.stop(0);
		}
	}

	@Test
	void tokenServiceSetsSpecCompliantHeaderAndClaimsAndExcludesForbiddenClaims() {
		Instant fixedNow = Instant.parse("2026-12-29T18:00:00Z");
		Clock clock = Clock.fixed(fixedNow, ZoneOffset.UTC);
		JwtEncoder encoder = mock(JwtEncoder.class);
		when(encoder.encode(any(JwtEncoderParameters.class))).thenReturn(new Jwt(
				"eyJ.payload.sig",
				fixedNow,
				fixedNow.plusSeconds(120),
				Map.of("alg", "RS256", "typ", "logout+jwt"),
				Map.of("sub", "user-123")
		));

		BackChannelLogoutProperties properties = new BackChannelLogoutProperties();
		properties.setTokenTtlSeconds(120);
		BackChannelLogoutTokenService tokenService = new BackChannelLogoutTokenService(encoder, properties, clock);
		Realm realm = new Realm(UUID.randomUUID(), "acme", "Acme", true, fixedNow, fixedNow);

		BackChannelLogoutTokenService.SignedLogoutToken result = tokenService.createLogoutToken(
				realm,
				"https://auth.example.com/realms/acme",
				"acme-web",
				"user-123",
				"opaque-sid-abc"
		);

		assertThat(result.tokenValue()).isEqualTo("eyJ.payload.sig");
		assertThat(result.jti()).isNotBlank();
		assertThat(result.toString()).doesNotContain("eyJ.payload.sig").contains("[REDACTED]");

		ArgumentCaptor<JwtEncoderParameters> captor = ArgumentCaptor.forClass(JwtEncoderParameters.class);
		verify(encoder).encode(captor.capture());
		JwtEncoderParameters params = captor.getValue();

		assertThat(params.getJwsHeader().getType()).isEqualTo("logout+jwt");
		Map<String, Object> claims = params.getClaims().getClaims();
		assertThat(params.getClaims().getIssuer().toString()).isEqualTo("https://auth.example.com/realms/acme");
		assertThat(claims.get("aud")).isEqualTo(List.of("acme-web"));
		assertThat(claims.get("sub")).isEqualTo("user-123");
		assertThat(claims.get("sid")).isEqualTo("opaque-sid-abc");
		assertThat(claims.get("iat")).isEqualTo(fixedNow);
		assertThat(claims.get("exp")).isEqualTo(fixedNow.plusSeconds(120));
		assertThat(claims.get("jti")).isEqualTo(result.jti());
		assertThat(claims.get("events")).isEqualTo(Map.of("http://schemas.openid.net/event/backchannel-logout", Map.of()));
		assertThat(claims).doesNotContainKeys("nonce", "at_hash", "c_hash", "auth_time");
	}

	@Test
	void tokenServiceOmitsSidWhenNull() {
		Instant fixedNow = Instant.parse("2026-12-29T18:00:00Z");
		JwtEncoder encoder = mock(JwtEncoder.class);
		when(encoder.encode(any(JwtEncoderParameters.class))).thenReturn(new Jwt(
				"eyJ.sub-only.sig",
				fixedNow,
				fixedNow.plusSeconds(120),
				Map.of("alg", "RS256", "typ", "logout+jwt"),
				Map.of("sub", "user-123")
		));

		BackChannelLogoutTokenService tokenService = new BackChannelLogoutTokenService(
				encoder, new BackChannelLogoutProperties(), Clock.fixed(fixedNow, ZoneOffset.UTC));
		Realm realm = new Realm(UUID.randomUUID(), "acme", "Acme", true, fixedNow, fixedNow);

		tokenService.createLogoutToken(realm, "https://auth.example.com/realms/acme", "acme-web", "user-123", null);

		ArgumentCaptor<JwtEncoderParameters> captor = ArgumentCaptor.forClass(JwtEncoderParameters.class);
		verify(encoder).encode(captor.capture());
		assertThat(captor.getValue().getClaims().getClaims()).doesNotContainKey("sid");
	}

	@Test
	void httpClientSendsFormEncodedPostAndClassifies2xx4003xx5xxAndSsrfCorrectly() {
		BackChannelLogoutHttpClient client = new BackChannelLogoutHttpClient(
				new ClientBackChannelLogoutUriValidator(true),
				Duration.ofSeconds(2),
				Duration.ofSeconds(2)
		);

		// 200 OK -> DELIVERED
		statusToReturn.set(200);
		var okResult = client.send("http://127.0.0.1:" + serverPort + "/logout", "jwt.part2.part3");
		assertThat(okResult.outcome()).isEqualTo(BackChannelLogoutHttpClient.Outcome.DELIVERED);
		assertThat(okResult.httpStatus()).isEqualTo(200);
		assertThat(capturedMethods).containsExactly("POST");
		assertThat(capturedContentTypes).containsExactly("application/x-www-form-urlencoded");
		assertThat(capturedBodies).containsExactly("logout_token=jwt.part2.part3");

		// 204 No Content -> DELIVERED
		statusToReturn.set(204);
		var noContentResult = client.send("http://127.0.0.1:" + serverPort + "/logout", "jwt2.part2.part3");
		assertThat(noContentResult.outcome()).isEqualTo(BackChannelLogoutHttpClient.Outcome.DELIVERED);
		assertThat(noContentResult.httpStatus()).isEqualTo(204);

		// 400 Bad Request -> PERMANENT_FAILURE (no retry per OIDC Back-Channel Logout 1.0)
		statusToReturn.set(400);
		var badRequestResult = client.send("http://127.0.0.1:" + serverPort + "/logout", "jwt3.part2.part3");
		assertThat(badRequestResult.outcome()).isEqualTo(BackChannelLogoutHttpClient.Outcome.PERMANENT_FAILURE);
		assertThat(badRequestResult.httpStatus()).isEqualTo(400);

		// 500 Internal Server Error -> RETRYABLE_FAILURE
		statusToReturn.set(500);
		var serverErrorResult = client.send("http://127.0.0.1:" + serverPort + "/logout", "jwt4.part2.part3");
		assertThat(serverErrorResult.outcome()).isEqualTo(BackChannelLogoutHttpClient.Outcome.RETRYABLE_FAILURE);
		assertThat(serverErrorResult.httpStatus()).isEqualTo(500);

		// 302 Redirect -> NOT followed, PERMANENT_FAILURE
		var redirectResult = client.send("http://127.0.0.1:" + serverPort + "/redirect", "jwt5.part2.part3");
		assertThat(redirectResult.outcome()).isEqualTo(BackChannelLogoutHttpClient.Outcome.PERMANENT_FAILURE);
		assertThat(redirectResult.httpStatus()).isEqualTo(302);
		assertThat(redirectResult.errorMessage()).contains("Redirects are not followed");
		assertThat(redirectTargetHits.get()).isZero();

		// Runtime SSRF private IP blocked even with allowInsecureTargets=true
		var ssrfResult = client.send("http://169.254.169.254/latest/meta-data", "jwt6.part2.part3");
		assertThat(ssrfResult.outcome()).isEqualTo(BackChannelLogoutHttpClient.Outcome.PERMANENT_FAILURE);
		assertThat(ssrfResult.httpStatus()).isNull();
	}

	@Test
	void backoffScheduleIsBoundedExponential() {
		assertThat(BackChannelLogoutService.computeBackoff(1)).isEqualTo(Duration.ofSeconds(10));
		assertThat(BackChannelLogoutService.computeBackoff(2)).isEqualTo(Duration.ofSeconds(30));
		assertThat(BackChannelLogoutService.computeBackoff(3)).isEqualTo(Duration.ofMinutes(2));
		assertThat(BackChannelLogoutService.computeBackoff(4)).isEqualTo(Duration.ofMinutes(10));
		assertThat(BackChannelLogoutService.computeBackoff(99)).isEqualTo(Duration.ofMinutes(10));
	}

}
