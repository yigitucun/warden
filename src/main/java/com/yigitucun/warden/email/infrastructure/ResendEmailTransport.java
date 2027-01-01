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
 * Delivers emails via the Resend HTTP API ({@code https://api.resend.com/emails}).
 * Uses reflection-free Jackson tree serialization for GraalVM Native Image readiness.
 */
@Component
public class ResendEmailTransport extends AbstractHttpEmailTransport {

	public static final String API_URL = "https://api.resend.com/emails";

	private final JsonMapper jsonMapper = JsonMapper.builder().build();

	@Autowired
	public ResendEmailTransport(RealmSmtpService realmSmtpService) {
		this(realmSmtpService, createDefaultRestClient());
	}

	ResendEmailTransport(RealmSmtpService realmSmtpService, RestClient restClient) {
		super(realmSmtpService, restClient);
	}

	@Override
	protected EmailProviderType providerType() {
		return EmailProviderType.RESEND;
	}

	@Override
	protected String providerDisplayName() {
		return "Resend";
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

		ObjectNode payload = this.jsonMapper.createObjectNode();
		payload.put("from", formatFrom(fromEmail, fromName));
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
		postEmail(
				settings,
				API_URL,
				"Bearer " + apiKey,
				MediaType.APPLICATION_JSON,
				jsonBody,
				apiKey,
				null
		);
	}

}
