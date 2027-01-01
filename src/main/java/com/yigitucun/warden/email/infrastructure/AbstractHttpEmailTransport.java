package com.yigitucun.warden.email.infrastructure;

import java.time.Duration;
import java.util.Optional;

import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailTemplateRenderer;
import com.yigitucun.warden.email.application.EmailTransport;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailProviderType;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

/**
 * Shared HTTP execution, timeout configuration, API-key resolution, and redacted error handling
 * for fixed-host HTTP API email transports (Resend, SendGrid, Mailgun).
 */
abstract class AbstractHttpEmailTransport implements EmailTransport {

	static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
	static final Duration READ_TIMEOUT = Duration.ofSeconds(10);

	private final RealmSmtpService realmSmtpService;
	private final RestClient restClient;
	private final Logger log;

	protected AbstractHttpEmailTransport(RealmSmtpService realmSmtpService, RestClient restClient) {
		this.realmSmtpService = realmSmtpService;
		this.restClient = restClient;
		this.log = LoggerFactory.getLogger(getClass());
	}

	protected abstract EmailProviderType providerType();

	protected abstract String providerDisplayName();

	@Override
	public final boolean supports(EmailProviderType providerType) {
		return providerType == providerType();
	}

	protected final String requireApiKey(RealmSmtpSettings settings) {
		Optional<String> apiKeyOpt = this.realmSmtpService.decryptApiKey(settings);
		if (apiKeyOpt.isEmpty()) {
			this.log.warn("{} email delivery skipped for realm {}: API key is not configured",
					providerDisplayName(), settings.realmId());
			throw new EmailDeliveryException(providerDisplayName() + " API key is not configured for this realm");
		}
		return apiKeyOpt.get();
	}

	protected final void postEmail(
			RealmSmtpSettings settings,
			String endpoint,
			String authorizationHeader,
			MediaType contentType,
			Object body,
			String secretToRedact,
			@Nullable String failureContext
	) {
		try {
			this.restClient.post()
					.uri(endpoint)
					.header(HttpHeaders.AUTHORIZATION, authorizationHeader)
					.contentType(contentType)
					.body(body)
					.retrieve()
					.toBodilessEntity();
		}
		catch (RestClientResponseException ex) {
			int status = ex.getStatusCode().value();
			this.log.warn("{} email delivery failed for realm {} with HTTP {}",
					providerDisplayName(), settings.realmId(), status);
			throw new EmailDeliveryException("Email provider rejected request with HTTP " + status);
		}
		catch (RuntimeException ex) {
			String contextSuffix = (failureContext != null && !failureContext.isBlank())
					? " (" + failureContext + ")"
					: "";
			this.log.warn("{} email delivery failed for realm {}{}: {} - {}",
					providerDisplayName(),
					settings.realmId(),
					contextSuffix,
					ex.getClass().getSimpleName(),
					sanitizeErrorMessage(ex.getMessage(), secretToRedact));
			throw new EmailDeliveryException("Failed to deliver email via " + providerDisplayName() + " HTTP API", ex);
		}
	}

	protected final Logger logger() {
		return this.log;
	}

	static String sanitizeErrorMessage(@Nullable String raw, @Nullable String secretToRedact) {
		if (raw == null || raw.isBlank()) {
			return "no detail";
		}
		String sanitized = (secretToRedact != null && !secretToRedact.isEmpty())
				? raw.replace(secretToRedact, "[REDACTED]")
				: raw;
		String singleLine = sanitized.replaceAll("[\\r\\n]+", " ").trim();
		return singleLine.length() > 300 ? singleLine.substring(0, 300) + "..." : singleLine;
	}

	static String formatFrom(String email, @Nullable String name) {
		String safeEmail = EmailTemplateRenderer.sanitizeHeaderValue(email);
		if (name == null || name.isBlank()) {
			return safeEmail;
		}
		String safeName = EmailTemplateRenderer.sanitizeHeaderValue(name);
		return safeName.isBlank() ? safeEmail : safeName + " <" + safeEmail + ">";
	}

	static RestClient createDefaultRestClient() {
		SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
		factory.setConnectTimeout(CONNECT_TIMEOUT);
		factory.setReadTimeout(READ_TIMEOUT);
		return RestClient.builder().requestFactory(factory).build();
	}

}
