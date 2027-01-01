package com.yigitucun.warden.email.infrastructure;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailTemplateRenderer;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailProviderType;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;

/**
 * Delivers emails via the Mailgun HTTP API (US or EU residency).
 * Re-validates {@code providerDomain} strictly before constructing the fixed-host URL.
 */
@Component
public class MailgunEmailTransport extends AbstractHttpEmailTransport {

	public static final String US_BASE_URL = "https://api.mailgun.net/v3/";
	public static final String EU_BASE_URL = "https://api.eu.mailgun.net/v3/";

	@Autowired
	public MailgunEmailTransport(RealmSmtpService realmSmtpService) {
		this(realmSmtpService, createDefaultRestClient());
	}

	MailgunEmailTransport(RealmSmtpService realmSmtpService, RestClient restClient) {
		super(realmSmtpService, restClient);
	}

	@Override
	protected EmailProviderType providerType() {
		return EmailProviderType.MAILGUN;
	}

	@Override
	protected String providerDisplayName() {
		return "Mailgun";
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

		String validatedDomain;
		try {
			validatedDomain = RealmSmtpService.validateMailgunDomain(settings.providerDomain());
		}
		catch (IllegalArgumentException ex) {
			logger().warn("Mailgun email delivery skipped for realm {}: invalid sending domain", settings.realmId());
			throw new EmailDeliveryException("Mailgun sending domain is invalid", ex);
		}

		String baseUrl = "eu".equalsIgnoreCase(settings.providerRegion()) ? EU_BASE_URL : US_BASE_URL;
		String endpoint = baseUrl + validatedDomain + "/messages";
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

		postEmail(
				settings,
				endpoint,
				"Basic " + basicCredentials,
				MediaType.APPLICATION_FORM_URLENCODED,
				formData,
				apiKey,
				"region=" + settings.providerRegion() + ", domain=" + validatedDomain
		);
	}

}
