package com.yigitucun.warden.email.infrastructure;

import com.yigitucun.warden.email.application.EmailTemplateRenderer;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailProviderType;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Delivers emails via the SendGrid v3 HTTP API (Global or EU residency).
 * Uses reflection-free Jackson tree serialization for GraalVM Native Image readiness.
 */
@Component
public class SendGridEmailTransport extends AbstractHttpEmailTransport {

	public static final String GLOBAL_API_URL = "https://api.sendgrid.com/v3/mail/send";
	public static final String EU_API_URL = "https://api.eu.sendgrid.com/v3/mail/send";

	private final JsonMapper jsonMapper = JsonMapper.builder().build();

	@Autowired
	public SendGridEmailTransport(RealmSmtpService realmSmtpService) {
		this(realmSmtpService, createDefaultRestClient());
	}

	SendGridEmailTransport(RealmSmtpService realmSmtpService, RestClient restClient) {
		super(realmSmtpService, restClient);
	}

	@Override
	protected EmailProviderType providerType() {
		return EmailProviderType.SENDGRID;
	}

	@Override
	protected String providerDisplayName() {
		return "SendGrid";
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
		String apiKey = requireApiKey(settings);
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
		postEmail(
				settings,
				endpoint,
				"Bearer " + apiKey,
				MediaType.APPLICATION_JSON,
				jsonBody,
				apiKey,
				"region=" + settings.providerRegion()
		);
	}

}
