package com.yigitucun.warden.oauth2.infrastructure;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;

import javax.net.ssl.SSLSocketFactory;

import com.yigitucun.warden.client.application.ClientBackChannelLogoutUriValidator;
import com.yigitucun.warden.outbound.OutboundUrlValidator;
import com.yigitucun.warden.outbound.PinnedOutboundHttpClient;
import org.jspecify.annotations.Nullable;

/**
 * SSRF-hardened HTTP client for OpenID Connect Back-Channel Logout 1.0 POST deliveries.
 *
 * <p>Uses {@link PinnedOutboundHttpClient} with redirects disabled, short connect/read/body
 * timeouts, and strict {@code application/x-www-form-urlencoded} POST body containing
 * {@code logout_token=<compact-jwt>}. Never logs or returns the raw {@code logout_token}.
 */
public class BackChannelLogoutHttpClient {

	private static final int MAX_RESPONSE_BYTES = 2048;
	private static final int MAX_ERROR_SNIPPET_LENGTH = 500;
	private static final String USER_AGENT = "Warden-OIDC-Logout/1.0";

	private final ClientBackChannelLogoutUriValidator urlValidator;
	private final PinnedOutboundHttpClient pinnedClient;
	private final Duration connectTimeout;
	private final Duration readTimeout;
	private final Duration bodyReadTimeout;

	public BackChannelLogoutHttpClient(
			ClientBackChannelLogoutUriValidator urlValidator,
			Duration connectTimeout,
			Duration readTimeout
	) {
		this(urlValidator, connectTimeout, readTimeout, readTimeout, null);
	}

	BackChannelLogoutHttpClient(
			ClientBackChannelLogoutUriValidator urlValidator,
			Duration connectTimeout,
			Duration readTimeout,
			Duration bodyReadTimeout,
			@Nullable SSLSocketFactory sslSocketFactory
	) {
		this.urlValidator = urlValidator;
		this.pinnedClient = new PinnedOutboundHttpClient(
				new OutboundUrlValidator(urlValidator.isAllowInsecureTargets()),
				sslSocketFactory
		);
		this.connectTimeout = connectTimeout;
		this.readTimeout = readTimeout;
		this.bodyReadTimeout = bodyReadTimeout;
	}

	public DeliveryHttpResult send(String targetUri, String compactLogoutToken) {
		ClientBackChannelLogoutUriValidator.ResolvedLogoutTarget resolved;
		try {
			resolved = this.urlValidator.validateAndResolveTarget(targetUri);
		}
		catch (IllegalArgumentException ex) {
			return DeliveryHttpResult.permanentFailure(null, truncate(ex.getMessage()));
		}

		String encodedFormBody = "logout_token=" + URLEncoder.encode(compactLogoutToken, StandardCharsets.UTF_8);
		PinnedOutboundHttpClient.OutboundHttpRequest request = new PinnedOutboundHttpClient.OutboundHttpRequest(
				resolved.uri().toString(),
				ClientBackChannelLogoutUriValidator.FIELD_NAME,
				ClientBackChannelLogoutUriValidator.MAX_URL_LENGTH,
				"POST",
				Map.of(
						"Content-Type", "application/x-www-form-urlencoded",
						"User-Agent", USER_AGENT,
						"Cache-Control", "no-store"
				),
				encodedFormBody.getBytes(StandardCharsets.US_ASCII),
				this.connectTimeout,
				this.readTimeout,
				this.bodyReadTimeout,
				MAX_RESPONSE_BYTES,
				true,
				true
		);

		try {
			OutboundUrlValidator.ResolvedTarget pinnedTarget =
					new OutboundUrlValidator.ResolvedTarget(resolved.uri(), resolved.addresses());
			PinnedOutboundHttpClient.OutboundHttpResponse response =
					this.pinnedClient.executeResolved(pinnedTarget, request);
			int statusCode = response.statusCode();
			if (statusCode >= 200 && statusCode < 300) {
				return DeliveryHttpResult.delivered(statusCode);
			}
			if (statusCode >= 300 && statusCode < 400) {
				return DeliveryHttpResult.permanentFailure(
						statusCode,
						truncate("Redirects are not followed (HTTP " + statusCode + ")")
				);
			}
			String bodySnippet = truncate(response.body() == null ? "" : response.body().replaceAll("\\s+", " ").trim());
			String errorMessage = (bodySnippet == null || bodySnippet.isBlank())
					? "HTTP " + statusCode
					: "HTTP " + statusCode + ": " + bodySnippet;
			if (statusCode == 400) {
				return DeliveryHttpResult.permanentFailure(statusCode, truncate(errorMessage));
			}
			return DeliveryHttpResult.retryableFailure(statusCode, truncate(errorMessage));
		}
		catch (PinnedOutboundHttpClient.OutboundHttpException ex) {
			String msg = ex.getMessage() != null ? ex.getMessage() : ex.getClass().getSimpleName();
			if (ex.reason() == PinnedOutboundHttpClient.OutboundHttpException.Reason.INVALID_URL) {
				return DeliveryHttpResult.permanentFailure(null, truncate(msg));
			}
			if (ex.reason() == PinnedOutboundHttpClient.OutboundHttpException.Reason.IO_ERROR) {
				return DeliveryHttpResult.retryableFailure(null, truncate("I/O error: " + msg));
			}
			return DeliveryHttpResult.retryableFailure(null, truncate(msg));
		}
		catch (RuntimeException ex) {
			String msg = ex.getMessage() != null ? ex.getMessage() : ex.getClass().getSimpleName();
			return DeliveryHttpResult.retryableFailure(null, truncate("Delivery error: " + msg));
		}
	}

	private static @Nullable String truncate(@Nullable String value) {
		if (value == null) {
			return null;
		}
		String trimmed = value.trim();
		if (trimmed.length() <= MAX_ERROR_SNIPPET_LENGTH) {
			return trimmed;
		}
		return trimmed.substring(0, MAX_ERROR_SNIPPET_LENGTH);
	}

	public enum Outcome {
		DELIVERED,
		PERMANENT_FAILURE,
		RETRYABLE_FAILURE
	}

	public record DeliveryHttpResult(
			Outcome outcome,
			@Nullable Integer httpStatus,
			@Nullable String errorMessage
	) {

		public static DeliveryHttpResult delivered(int httpStatus) {
			return new DeliveryHttpResult(Outcome.DELIVERED, httpStatus, null);
		}

		public static DeliveryHttpResult permanentFailure(@Nullable Integer httpStatus, @Nullable String errorMessage) {
			return new DeliveryHttpResult(Outcome.PERMANENT_FAILURE, httpStatus, errorMessage);
		}

		public static DeliveryHttpResult retryableFailure(@Nullable Integer httpStatus, @Nullable String errorMessage) {
			return new DeliveryHttpResult(Outcome.RETRYABLE_FAILURE, httpStatus, errorMessage);
		}

	}

}
