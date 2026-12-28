package com.yigitucun.warden.webhook.infrastructure;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.Executors;

import com.sun.net.httpserver.HttpServer;
import com.yigitucun.warden.webhook.application.WebhookUrlValidator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class WebhookHttpClientTest {

	private HttpServer server;
	private String baseUrl;
	private WebhookHttpClient client;

	@BeforeEach
	void setUp() throws IOException {
		this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		this.server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
		this.baseUrl = "http://127.0.0.1:" + this.server.getAddress().getPort();

		this.server.createContext("/ok", exchange -> {
			exchange.getRequestBody().readAllBytes();
			byte[] resp = "ok".getBytes(StandardCharsets.UTF_8);
			exchange.sendResponseHeaders(200, resp.length);
			try (OutputStream os = exchange.getResponseBody()) {
				os.write(resp);
			}
		});

		this.server.createContext("/slowloris-stall", exchange -> {
			exchange.getRequestBody().readAllBytes();
			// Send 200 headers immediately, write 1 byte, then stall indefinitely
			exchange.sendResponseHeaders(200, 0);
			try (OutputStream os = exchange.getResponseBody()) {
				os.write('x');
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

		this.server.createContext("/slowloris-trickle", exchange -> {
			exchange.getRequestBody().readAllBytes();
			exchange.sendResponseHeaders(200, 0);
			try (OutputStream os = exchange.getResponseBody()) {
				for (int i = 0; i < 100; i++) {
					os.write('a');
					os.flush();
					try {
						Thread.sleep(60);
					}
					catch (InterruptedException ignored) {
						Thread.currentThread().interrupt();
						break;
					}
				}
			}
			catch (IOException ignored) {
			}
		});

		this.server.start();

		this.client = new WebhookHttpClient(
				new WebhookUrlValidator(true),
				Duration.ofSeconds(2),
				Duration.ofSeconds(5),
				Duration.ofMillis(250)
		);
	}

	@AfterEach
	void tearDown() {
		if (this.server != null) {
			this.server.stop(0);
		}
	}

	@Test
	void deliversNormalFastWebhookSuccessfully() {
		WebhookHttpClient.DeliveryHttpResult result = this.client.send(
				this.baseUrl + "/ok",
				"USER_CREATED",
				UUID.randomUUID(),
				"t=1,v1=sig",
				"{\"ok\":true}"
		);

		assertThat(result.succeeded()).isTrue();
		assertThat(result.httpStatus()).isEqualTo(200);
		assertThat(result.errorMessage()).isNull();
	}

	@Test
	void abortsSlowlorisStalledResponseBodyWithinDeadline() {
		long startMs = System.currentTimeMillis();
		WebhookHttpClient.DeliveryHttpResult result = this.client.send(
				this.baseUrl + "/slowloris-stall",
				"USER_CREATED",
				UUID.randomUUID(),
				"t=1,v1=sig",
				"{\"ok\":true}"
		);
		long elapsedMs = System.currentTimeMillis() - startMs;

		assertThat(result.succeeded()).isFalse();
		assertThat(result.errorMessage()).containsIgnoringCase("timed out");
		assertThat(elapsedMs).isLessThan(3_000L);
		assertThat(Thread.currentThread().isInterrupted()).isFalse();
	}

	@Test
	void usesPinnedResolvedIpWithoutPerformingSecondDnsLookup() {
		java.util.concurrent.atomic.AtomicInteger dnsCalls = new java.util.concurrent.atomic.AtomicInteger();
		WebhookUrlValidator pinnedValidator = new WebhookUrlValidator(true, host -> {
			dnsCalls.incrementAndGet();
			if ("pinned-proof.invalid".equals(host)) {
				return new java.net.InetAddress[] { java.net.InetAddress.getByName("127.0.0.1") };
			}
			throw new java.net.UnknownHostException(host);
		});
		WebhookHttpClient pinnedClient = new WebhookHttpClient(pinnedValidator);
		int port = this.server.getAddress().getPort();

		WebhookHttpClient.DeliveryHttpResult result = pinnedClient.send(
				"http://pinned-proof.invalid:" + port + "/ok",
				"USER_CREATED",
				UUID.randomUUID(),
				"t=1,v1=sig",
				"{\"ok\":true}"
		);

		assertThat(result.succeeded()).isTrue();
		assertThat(result.httpStatus()).isEqualTo(200);
		assertThat(dnsCalls.get()).isEqualTo(1);
	}

	@Test
	void abortsSlowlorisTrickledResponseBodyWithinDeadline() {
		long startMs = System.currentTimeMillis();
		WebhookHttpClient.DeliveryHttpResult result = this.client.send(
				this.baseUrl + "/slowloris-trickle",
				"USER_CREATED",
				UUID.randomUUID(),
				"t=1,v1=sig",
				"{\"ok\":true}"
		);
		long elapsedMs = System.currentTimeMillis() - startMs;

		assertThat(result.succeeded()).isFalse();
		assertThat(result.errorMessage()).containsIgnoringCase("timed out");
		assertThat(elapsedMs).isLessThan(3_000L);
		assertThat(Thread.currentThread().isInterrupted()).isFalse();
	}

}
