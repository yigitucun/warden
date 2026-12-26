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
 * Delivers emails via the SendGrid v3 HTTP API (Global or EU residency).
 * Uses reflection-free Jackson tree serialization for GraalVM Native Image readiness.
 */
@Component
public class SendGridEmailTransport implements EmailTransport {

	public static final String GLOBAL_API_URL = "https://api.sendgrid.com/v3/mail/send";
	public static final String EU_API_URL = "https://api.eu.sendgrid.com/v3/mail/send";
	private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
	private static final Duration READ_TIMEOUT = Duration.ofSeconds(10);
	private static final Logger log = LoggerFactory.getLogger(SendGridEmailTransport.class);

	private final RealmSmtpService realmSmtpService;
	private final RestClient restClient;
	private final JsonMapper jsonMapper = JsonMapper.builder().build();

	@Autowired
	public SendGridEmailTransport(RealmSmtpService realmSmtpService) {
		this(realmSmtpService, createDefaultRestClient());
	}

	SendGridEmailTransport(RealmSmtpService realmSmtpService, RestClient restClient) {
		this.realmSmtpService = realmSmtpService;
		this.restClient = restClient;
	}

	@Override
	public boolean supports(EmailProviderType providerType) {
		return providerType == EmailProviderType.SENDGRID;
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
			log.warn("SendGrid email delivery skipped for realm {}: API key is not configured", settings.realmId());
			throw new EmailDeliveryException("SendGrid API key is not configured for this realm");
		}

		String endpoint = "eu".equalsIgnoreCase(settings.providerRegion()) ? EU_API_URL : GLOBAL_API_URL;

		ObjectNode payload = this.jsonMapper.createObjectNode();
		ArrayNode personalizations = payload.putArray("personalizations");
		ObjectNode p0 = personalizations.addObject();
		ArrayNode toArr = p0.putArray("to");
		toArr.addObject().put("email", toAddress.trim());

		ObjectNode fromObj = payload.putObject("from");
		fromObj.put("email", EmailTemplateRenderer.sanitizeHeaderValue(fromEmail));
		if (fromName != null && !fromName.isBlank()) {
			String safeName = EmailTemplateRenderer.sanitizeHeaderValue(fromName);
			if (!safeName.isBlank()) {
				fromObj.put("name", safeName);
			}
		}

		payload.put("subject", EmailTemplateRenderer.sanitizeHeaderValue(subject));
		ArrayNode content = payload.putArray("content");
		if (plainTextBody != null && !plainTextBody.isBlank()) {
			ObjectNode textPart = content.addObject();
			textPart.put("type", "text/plain");
			textPart.put("value", plainTextBody);
		}
		if (htmlBody != null && !htmlBody.isBlank()) {
			ObjectNode htmlPart = content.addObject();
			htmlPart.put("type", "text/html");
			htmlPart.put("value", htmlBody);
		}
		if (content.isEmpty()) {
			ObjectNode emptyPart = content.addObject();
			emptyPart.put("type", "text/plain");
			emptyPart.put("value", "");
		}

		String jsonBody = this.jsonMapper.writeValueAsString(payload);
		String apiKey = apiKeyOpt.get();
		try {
			this.restClient.post()
					.uri(endpoint)
					.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiKey)
					.contentType(MediaType.APPLICATION_JSON)
					.body(jsonBody)
					.retrieve()
					.toBodilessEntity();
		}
		catch (RestClientResponseException ex) {
			int status = ex.getStatusCode().value();
			log.warn("SendGrid email delivery failed for realm {} with HTTP {}", settings.realmId(), status);
			throw new EmailDeliveryException("Email provider rejected request with HTTP " + status);
		}
		catch (RuntimeException ex) {
			log.warn("SendGrid email delivery failed for realm {} (region={}): {} - {}",
					settings.realmId(),
					settings.providerRegion(),
					ex.getClass().getSimpleName(),
					sanitizeErrorMessage(ex.getMessage(), apiKey));
			throw new EmailDeliveryException("Failed to deliver email via SendGrid HTTP API", ex);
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

	private static RestClient createDefaultRestClient() {
		SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
		factory.setConnectTimeout(CONNECT_TIMEOUT);
		factory.setReadTimeout(READ_TIMEOUT);
		return RestClient.builder().requestFactory(factory).build();
	}

}
