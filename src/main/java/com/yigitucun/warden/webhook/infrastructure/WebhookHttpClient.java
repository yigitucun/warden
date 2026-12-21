package com.yigitucun.warden.webhook.infrastructure;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.UUID;

import com.yigitucun.warden.webhook.application.WebhookSigner;
import com.yigitucun.warden.webhook.application.WebhookUrlValidator;
import com.yigitucun.warden.webhook.application.WebhookValidationException;

/**
 * SSRF-hardened HTTP client for outbound webhook delivery.
 *
 * <p>Uses {@link HttpClient.Redirect#NEVER}, short connect/read timeouts, and a 4 KiB
 * response body cap. Re-validates target URL scheme and DNS resolution immediately before
 * each delivery attempt to narrow DNS-rebinding windows. Note that standard JDK
 * {@link HttpClient} performs its own socket-level DNS lookup and does not expose a public
 * socket factory to pin the pre-validated {@link java.net.InetAddress} while preserving
 * TLS SNI and hostname verification.
 */
public class WebhookHttpClient {

	private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
	private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);
	private static final int MAX_RESPONSE_BYTES = 4096;
	private static final int MAX_ERROR_SNIPPET_LENGTH = 500;
	private static final String USER_AGENT = "Warden-Webhooks/1.0";

	private final WebhookUrlValidator urlValidator;
	private final HttpClient httpClient;

	public WebhookHttpClient(WebhookUrlValidator urlValidator) {
		this.urlValidator = urlValidator;
		this.httpClient = HttpClient.newBuilder()
				.connectTimeout(CONNECT_TIMEOUT)
				.followRedirects(HttpClient.Redirect.NEVER)
				.build();
	}

	public DeliveryHttpResult send(
			String targetUrl,
			String eventType,
			UUID deliveryId,
			String signatureHeader,
			String rawJsonPayload
	) {
		URI validatedUri;
		try {
			validatedUri = this.urlValidator.validateAndResolve(targetUrl);
		}
		catch (WebhookValidationException ex) {
			return DeliveryHttpResult.failure(null, truncate(ex.getMessage()));
		}

		HttpRequest request = HttpRequest.newBuilder(validatedUri)
				.timeout(REQUEST_TIMEOUT)
				.header("Content-Type", "application/json; charset=utf-8")
				.header("User-Agent", USER_AGENT)
				.header(WebhookSigner.HEADER_EVENT, eventType)
				.header(WebhookSigner.HEADER_DELIVERY, deliveryId.toString())
				.header(WebhookSigner.HEADER_SIGNATURE, signatureHeader)
				.POST(HttpRequest.BodyPublishers.ofString(rawJsonPayload, StandardCharsets.UTF_8))
				.build();

		try {
			HttpResponse<InputStream> response = this.httpClient.send(request, HttpResponse.BodyHandlers.ofInputStream());
			int statusCode = response.statusCode();
			String bodySnippet = readCappedSnippet(response.body());
			if (statusCode >= 200 && statusCode < 300) {
				return DeliveryHttpResult.success(statusCode);
			}
			if (statusCode >= 300 && statusCode < 400) {
				return DeliveryHttpResult.failure(statusCode, truncate("Redirects are not followed (HTTP " + statusCode + ")"));
			}
			String errorMessage = bodySnippet.isBlank()
					? "HTTP " + statusCode
					: "HTTP " + statusCode + ": " + bodySnippet;
			return DeliveryHttpResult.failure(statusCode, truncate(errorMessage));
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			return DeliveryHttpResult.failure(null, "Delivery interrupted");
		}
		catch (IOException ex) {
			String msg = ex.getMessage() != null ? ex.getMessage() : ex.getClass().getSimpleName();
			return DeliveryHttpResult.failure(null, truncate("I/O error: " + msg));
		}
		catch (RuntimeException ex) {
			String msg = ex.getMessage() != null ? ex.getMessage() : ex.getClass().getSimpleName();
			return DeliveryHttpResult.failure(null, truncate("Delivery error: " + msg));
		}
	}

	private static String readCappedSnippet(InputStream bodyStream) throws IOException {
		if (bodyStream == null) {
			return "";
		}
		try (InputStream in = bodyStream) {
			ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(512, MAX_RESPONSE_BYTES));
			byte[] buffer = new byte[512];
			int remaining = MAX_RESPONSE_BYTES;
			int read;
			while (remaining > 0 && (read = in.read(buffer, 0, Math.min(buffer.length, remaining))) != -1) {
				out.write(buffer, 0, read);
				remaining -= read;
			}
			String raw = out.toString(StandardCharsets.UTF_8).replaceAll("\\s+", " ").trim();
			return truncate(raw);
		}
	}

	private static String truncate(String value) {
		if (value == null) {
			return null;
		}
		String trimmed = value.trim();
		if (trimmed.length() <= MAX_ERROR_SNIPPET_LENGTH) {
			return trimmed;
		}
		return trimmed.substring(0, MAX_ERROR_SNIPPET_LENGTH);
	}

	public record DeliveryHttpResult(boolean succeeded, Integer httpStatus, String errorMessage) {

		public static DeliveryHttpResult success(int httpStatus) {
			return new DeliveryHttpResult(true, httpStatus, null);
		}

		public static DeliveryHttpResult failure(Integer httpStatus, String errorMessage) {
			return new DeliveryHttpResult(false, httpStatus, errorMessage);
		}

	}

}
