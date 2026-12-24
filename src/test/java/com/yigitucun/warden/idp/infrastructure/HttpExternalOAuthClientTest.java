package com.yigitucun.warden.idp.infrastructure;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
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
				HttpClient.newHttpClient(),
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
				HttpClient.newHttpClient(),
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
				HttpClient.newHttpClient(),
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
