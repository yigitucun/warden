package com.yigitucun.warden.webhook.infrastructure;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;

import javax.net.ssl.SSLSocketFactory;

import com.yigitucun.warden.outbound.OutboundUrlValidator;
import com.yigitucun.warden.outbound.PinnedOutboundHttpClient;
import com.yigitucun.warden.webhook.application.WebhookSigner;
import com.yigitucun.warden.webhook.application.WebhookUrlValidator;
import com.yigitucun.warden.webhook.application.WebhookValidationException;

/**
 * SSRF-hardened HTTP client for outbound webhook delivery using {@link PinnedOutboundHttpClient}.
 *
 * <p>Resolves and validates DNS exactly once per delivery attempt, connects directly to the
 * validated IP address (eliminating DNS-rebinding TOCTOU while preserving TLS SNI and hostname
 * verification), disables redirects, and enforces a hard post-header body-read deadline and
 * 4 KiB response body cap.
 */
public class WebhookHttpClient {

	private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
	private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);
	private static final Duration BODY_READ_TIMEOUT = Duration.ofSeconds(10);
	private static final int MAX_RESPONSE_BYTES = 4096;
	private static final int MAX_ERROR_SNIPPET_LENGTH = 500;
	private static final String USER_AGENT = "Warden-Webhooks/1.0";

	private final WebhookUrlValidator urlValidator;
	private final PinnedOutboundHttpClient pinnedClient;
	private final Duration connectTimeout;
	private final Duration requestTimeout;
	private final Duration bodyReadTimeout;

	public WebhookHttpClient(WebhookUrlValidator urlValidator) {
		this(urlValidator, CONNECT_TIMEOUT, REQUEST_TIMEOUT, BODY_READ_TIMEOUT, null);
	}

	WebhookHttpClient(
			WebhookUrlValidator urlValidator,
			Duration connectTimeout,
			Duration requestTimeout,
			Duration bodyReadTimeout
	) {
		this(urlValidator, connectTimeout, requestTimeout, bodyReadTimeout, null);
	}

	WebhookHttpClient(
			WebhookUrlValidator urlValidator,
			Duration connectTimeout,
			Duration requestTimeout,
			Duration bodyReadTimeout,
			SSLSocketFactory sslSocketFactory
	) {
		this.urlValidator = urlValidator;
		this.pinnedClient = new PinnedOutboundHttpClient(
				new OutboundUrlValidator(urlValidator.isAllowInsecureTargets()),
				sslSocketFactory
		);
		this.connectTimeout = connectTimeout;
		this.requestTimeout = requestTimeout;
		this.bodyReadTimeout = bodyReadTimeout;
	}

	public DeliveryHttpResult send(
			String targetUrl,
			String eventType,
			UUID deliveryId,
			String signatureHeader,
			String rawJsonPayload
	) {
		OutboundUrlValidator.ResolvedTarget target;
		try {
			target = this.urlValidator.validateAndResolveTarget(targetUrl);
		}
		catch (WebhookValidationException ex) {
			return DeliveryHttpResult.failure(null, truncate(ex.getMessage()));
		}

		PinnedOutboundHttpClient.OutboundHttpRequest request = new PinnedOutboundHttpClient.OutboundHttpRequest(
				target.uri().toString(),
				"Target URL",
				OutboundUrlValidator.DEFAULT_MAX_URL_LENGTH,
				"POST",
				Map.of(
						"Content-Type", "application/json; charset=utf-8",
						"User-Agent", USER_AGENT,
						WebhookSigner.HEADER_EVENT, eventType,
						WebhookSigner.HEADER_DELIVERY, deliveryId.toString(),
						WebhookSigner.HEADER_SIGNATURE, signatureHeader
				),
				rawJsonPayload.getBytes(StandardCharsets.UTF_8),
				this.connectTimeout,
				this.requestTimeout,
				this.bodyReadTimeout,
				MAX_RESPONSE_BYTES,
				true,
				true
		);

		try {
			PinnedOutboundHttpClient.OutboundHttpResponse response =
					this.pinnedClient.executeResolved(target, request);
			int statusCode = response.statusCode();
			String bodySnippet = truncate(response.body() == null ? "" : response.body().replaceAll("\\s+", " ").trim());
			if (statusCode >= 200 && statusCode < 300) {
				return DeliveryHttpResult.success(statusCode);
			}
			if (statusCode >= 300 && statusCode < 400) {
				return DeliveryHttpResult.failure(statusCode, truncate("Redirects are not followed (HTTP " + statusCode + ")"));
			}
			String errorMessage = bodySnippet == null || bodySnippet.isBlank()
					? "HTTP " + statusCode
					: "HTTP " + statusCode + ": " + bodySnippet;
			return DeliveryHttpResult.failure(statusCode, truncate(errorMessage));
		}
		catch (PinnedOutboundHttpClient.OutboundHttpException ex) {
			String msg = ex.getMessage() != null ? ex.getMessage() : ex.getClass().getSimpleName();
			if (ex.reason() == PinnedOutboundHttpClient.OutboundHttpException.Reason.IO_ERROR) {
				return DeliveryHttpResult.failure(null, truncate("I/O error: " + msg));
			}
			return DeliveryHttpResult.failure(null, truncate(msg));
		}
		catch (RuntimeException ex) {
			String msg = ex.getMessage() != null ? ex.getMessage() : ex.getClass().getSimpleName();
			return DeliveryHttpResult.failure(null, truncate("Delivery error: " + msg));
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
