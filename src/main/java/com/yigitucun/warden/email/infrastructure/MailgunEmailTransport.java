package com.yigitucun.warden.email.infrastructure;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Optional;

import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailTemplateRenderer;
import com.yigitucun.warden.email.application.EmailTransport;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailProviderType;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

/**
 * Delivers emails via the Mailgun HTTP API (US or EU residency).
 * Re-validates {@code providerDomain} strictly before constructing the fixed-host URL.
 */
@Component
public class MailgunEmailTransport implements EmailTransport {

	public static final String US_BASE_URL = "https://api.mailgun.net/v3/";
	public static final String EU_BASE_URL = "https://api.eu.mailgun.net/v3/";
	private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
	private static final Duration READ_TIMEOUT = Duration.ofSeconds(10);
	private static final Logger log = LoggerFactory.getLogger(MailgunEmailTransport.class);

	private final RealmSmtpService realmSmtpService;
	private final RestClient restClient;

	@Autowired
	public MailgunEmailTransport(RealmSmtpService realmSmtpService) {
		this(realmSmtpService, createDefaultRestClient());
	}

	MailgunEmailTransport(RealmSmtpService realmSmtpService, RestClient restClient) {
		this.realmSmtpService = realmSmtpService;
		this.restClient = restClient;
	}

	@Override
	public boolean supports(EmailProviderType providerType) {
		return providerType == EmailProviderType.MAILGUN;
	}

	@Override
	public void send(
			RealmSmtpSettings settings,
			String fromEmail,
			String fromName,
			String toAddress,
			String subject,
			String plainTextBody,
			String htmlBody
	) {
		Optional<String> apiKeyOpt = this.realmSmtpService.decryptApiKey(settings);
		if (apiKeyOpt.isEmpty()) {
			log.warn("Mailgun email delivery skipped for realm {}: API key is not configured", settings.realmId());
			throw new EmailDeliveryException("Mailgun API key is not configured for this realm");
		}

		String validatedDomain;
		try {
			validatedDomain = RealmSmtpService.validateMailgunDomain(settings.providerDomain());
		}
		catch (IllegalArgumentException ex) {
			log.warn("Mailgun email delivery skipped for realm {}: invalid sending domain", settings.realmId());
			throw new EmailDeliveryException("Mailgun sending domain is invalid", ex);
		}

		String baseUrl = "eu".equalsIgnoreCase(settings.providerRegion()) ? EU_BASE_URL : US_BASE_URL;
		String endpoint = baseUrl + validatedDomain + "/messages";
		String apiKey = apiKeyOpt.get();

		String basicCredentials = Base64.getEncoder().encodeToString(
				("api:" + apiKey).getBytes(StandardCharsets.UTF_8));

		MultiValueMap<String, String> formData = new LinkedMultiValueMap<>();
		formData.add("from", formatFrom(fromEmail, fromName));
		formData.add("to", toAddress.trim());
		formData.add("subject", EmailTemplateRenderer.sanitizeHeaderValue(subject));
		if (plainTextBody != null && !plainTextBody.isBlank()) {
			formData.add("text", plainTextBody);
		}
		if (htmlBody != null && !htmlBody.isBlank()) {
			formData.add("html", htmlBody);
		}

		try {
			this.restClient.post()
					.uri(endpoint)
					.header(HttpHeaders.AUTHORIZATION, "Basic " + basicCredentials)
					.contentType(MediaType.APPLICATION_FORM_URLENCODED)
					.body(formData)
					.retrieve()
					.toBodilessEntity();
		}
		catch (RestClientResponseException ex) {
			int status = ex.getStatusCode().value();
			log.warn("Mailgun email delivery failed for realm {} with HTTP {}", settings.realmId(), status);
			throw new EmailDeliveryException("Email provider rejected request with HTTP " + status);
		}
		catch (RuntimeException ex) {
			log.warn("Mailgun email delivery failed for realm {} (region={}, domain={}): {} - {}",
					settings.realmId(),
					settings.providerRegion(),
					validatedDomain,
					ex.getClass().getSimpleName(),
					sanitizeErrorMessage(ex.getMessage(), apiKey));
			throw new EmailDeliveryException("Failed to deliver email via Mailgun HTTP API", ex);
		}
	}

	private static String sanitizeErrorMessage(String raw, String secretToRedact) {
		if (raw == null || raw.isBlank()) {
			return "no detail";
		}
		String sanitized = secretToRedact != null && !secretToRedact.isEmpty()
				? raw.replace(secretToRedact, "[REDACTED]")
				: raw;
		String singleLine = sanitized.replaceAll("[\\r\\n]+", " ").trim();
		return singleLine.length() > 300 ? singleLine.substring(0, 300) + "..." : singleLine;
	}

	private static String formatFrom(String email, String name) {
		String safeEmail = EmailTemplateRenderer.sanitizeHeaderValue(email);
		if (name == null || name.isBlank()) {
			return safeEmail;
		}
		String safeName = EmailTemplateRenderer.sanitizeHeaderValue(name);
		return safeName.isBlank() ? safeEmail : safeName + " <" + safeEmail + ">";
	}

	private static RestClient createDefaultRestClient() {
		SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
		factory.setConnectTimeout(CONNECT_TIMEOUT);
		factory.setReadTimeout(READ_TIMEOUT);
		return RestClient.builder().requestFactory(factory).build();
	}

}
