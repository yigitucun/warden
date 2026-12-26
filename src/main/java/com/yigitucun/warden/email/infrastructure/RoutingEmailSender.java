package com.yigitucun.warden.email.infrastructure;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.EmailTemplateRenderer;
import com.yigitucun.warden.email.application.EmailTransport;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailProviderType;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Single {@link EmailSender} bean that routes outbound emails to the realm's active
 * {@link EmailTransport} (Resend, SendGrid, Mailgun, Amazon SES, or Custom SMTP).
 */
@Component
public class RoutingEmailSender implements EmailSender {

	private static final Logger log = LoggerFactory.getLogger(RoutingEmailSender.class);

	private final RealmSmtpService realmSmtpService;
	private final List<EmailTransport> transports;

	public RoutingEmailSender(RealmSmtpService realmSmtpService, List<EmailTransport> transports) {
		this.realmSmtpService = realmSmtpService;
		this.transports = List.copyOf(transports);
	}

	@Override
	public void send(UUID realmId, String toAddress, String subject, String plainTextBody, String htmlBody) {
		send(realmId, null, toAddress, subject, plainTextBody, htmlBody);
	}

	@Override
	public void send(
			UUID realmId,
			String fromAddressOverride,
			String toAddress,
			String subject,
			String plainTextBody,
			String htmlBody
	) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		if (!RealmSmtpService.isValidEmail(toAddress)) {
			throw new IllegalArgumentException("Recipient email address must be valid");
		}

		RealmSmtpSettings settings = this.realmSmtpService.getOrDefaults(realmId);
		if (!settings.enabled()) {
			log.warn("Email delivery rejected for realm {}: email provider is disabled (provider={})",
					realmId, settings.providerType().name());
			throw new EmailDeliveryException("Email provider is not enabled for this realm");
		}

		EmailTemplateRenderer.ParsedFromAddress resolvedFrom = resolveFrom(realmId, settings, fromAddressOverride);
		if (resolvedFrom == null || !RealmSmtpService.isValidEmail(resolvedFrom.address())) {
			log.warn("Email delivery rejected for realm {}: invalid or missing From address (provider={})",
					realmId, settings.providerType().name());
			throw new EmailDeliveryException("A valid From address is required for email delivery");
		}

		EmailProviderType providerType = settings.providerType();
		EmailTransport transport = this.transports.stream()
				.filter(t -> t.supports(providerType))
				.findFirst()
				.orElseThrow(() -> {
					log.warn("Email delivery rejected for realm {}: unsupported email provider {}",
							realmId, providerType);
					return new EmailDeliveryException("Unsupported email provider: " + providerType);
				});

		String safeSubject = EmailTemplateRenderer.sanitizeHeaderValue(subject != null ? subject : "");
		transport.send(
				settings,
				resolvedFrom.address(),
				resolvedFrom.displayName(),
				toAddress.trim(),
				safeSubject,
				plainTextBody != null ? plainTextBody : "",
				htmlBody
		);
	}

	private static EmailTemplateRenderer.ParsedFromAddress resolveFrom(
			UUID realmId,
			RealmSmtpSettings settings,
			String fromAddressOverride
	) {
		if (fromAddressOverride != null && !fromAddressOverride.isBlank()) {
			EmailTemplateRenderer.ParsedFromAddress parsed = EmailTemplateRenderer.parseFromHeader(fromAddressOverride);
			if (parsed != null) {
				return parsed;
			}
			log.warn("Ignoring invalid template From header override for realm {}", realmId);
		}
		String configured = settings.fromAddress();
		if (configured == null || configured.isBlank()) {
			return null;
		}
		if (RealmSmtpService.isValidEmail(configured)) {
			String name = settings.fromName() != null && !settings.fromName().isBlank()
					? EmailTemplateRenderer.sanitizeHeaderValue(settings.fromName())
					: null;
			return new EmailTemplateRenderer.ParsedFromAddress(configured.trim(), name);
		}
		return EmailTemplateRenderer.parseFromHeader(configured);
	}

}
