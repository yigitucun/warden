package com.yigitucun.warden.email.infrastructure;

import java.time.Duration;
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
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Delivers emails via the Resend HTTP API ({@code https://api.resend.com/emails}).
 * Uses reflection-free Jackson tree serialization for GraalVM Native Image readiness.
 */
@Component
public class ResendEmailTransport implements EmailTransport {

	public static final String API_URL = "https://api.resend.com/emails";
	private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
	private static final Duration READ_TIMEOUT = Duration.ofSeconds(10);
	private static final Logger log = LoggerFactory.getLogger(ResendEmailTransport.class);

	private final RealmSmtpService realmSmtpService;
	private final RestClient restClient;
	private final JsonMapper jsonMapper = JsonMapper.builder().build();

	@Autowired
	public ResendEmailTransport(RealmSmtpService realmSmtpService) {
		this(realmSmtpService, createDefaultRestClient());
	}

	ResendEmailTransport(RealmSmtpService realmSmtpService, RestClient restClient) {
		this.realmSmtpService = realmSmtpService;
		this.restClient = restClient;
	}

	@Override
	public boolean supports(EmailProviderType providerType) {
		return providerType == EmailProviderType.RESEND;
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
			log.warn("Resend email delivery skipped for realm {}: API key is not configured", settings.realmId());
			throw new EmailDeliveryException("Resend API key is not configured for this realm");
		}

		String formattedFrom = formatFrom(fromEmail, fromName);
		ObjectNode payload = this.jsonMapper.createObjectNode();
		payload.put("from", formattedFrom);
		ArrayNode toArray = payload.putArray("to");
		toArray.add(toAddress.trim());
		payload.put("subject", EmailTemplateRenderer.sanitizeHeaderValue(subject));
		if (plainTextBody != null && !plainTextBody.isBlank()) {
			payload.put("text", plainTextBody);
		}
		if (htmlBody != null && !htmlBody.isBlank()) {
			payload.put("html", htmlBody);
		}

		String jsonBody = this.jsonMapper.writeValueAsString(payload);
		String apiKey = apiKeyOpt.get();
		try {
			this.restClient.post()
					.uri(API_URL)
					.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiKey)
					.contentType(MediaType.APPLICATION_JSON)
					.body(jsonBody)
					.retrieve()
					.toBodilessEntity();
		}
		catch (RestClientResponseException ex) {
			int status = ex.getStatusCode().value();
			log.warn("Resend email delivery failed for realm {} with HTTP {}", settings.realmId(), status);
			throw new EmailDeliveryException("Email provider rejected request with HTTP " + status);
		}
		catch (RuntimeException ex) {
			log.warn("Resend email delivery failed for realm {}: {} - {}",
					settings.realmId(), ex.getClass().getSimpleName(), sanitizeErrorMessage(ex.getMessage(), apiKey));
			throw new EmailDeliveryException("Failed to deliver email via Resend HTTP API", ex);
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
