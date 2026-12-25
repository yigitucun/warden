package com.yigitucun.warden.email.infrastructure;

import java.nio.charset.StandardCharsets;
import java.util.Properties;
import java.util.UUID;

import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.EmailTemplateRenderer;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import jakarta.mail.internet.MimeMessage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.mail.MailException;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Component;

@Component
public class SmtpEmailSender implements EmailSender {

	private static final Logger log = LoggerFactory.getLogger(SmtpEmailSender.class);
	private static final String DEFAULT_TIMEOUT_MS = "10000";

	private final RealmSmtpService realmSmtpService;

	public SmtpEmailSender(RealmSmtpService realmSmtpService) {
		this.realmSmtpService = realmSmtpService;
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
			throw new EmailDeliveryException("SMTP is not enabled for this realm");
		}

		if (settings.host() == null || settings.host().isBlank()
				|| settings.fromAddress() == null || settings.fromAddress().isBlank()) {
			throw new EmailDeliveryException("SMTP configuration is incomplete for this realm");
		}

		String safeSubject = EmailTemplateRenderer.sanitizeHeaderValue(subject != null ? subject : "");
		EmailTemplateRenderer.ParsedFromAddress overrideFrom = null;
		if (fromAddressOverride != null && !fromAddressOverride.isBlank()) {
			overrideFrom = EmailTemplateRenderer.parseFromHeader(fromAddressOverride);
			if (overrideFrom == null) {
				log.warn("Ignoring invalid template From header override for realm {}", realmId);
			}
		}

		JavaMailSenderImpl mailSender = createMailSender(settings);
		try {
			MimeMessage message = mailSender.createMimeMessage();
			boolean multipart = htmlBody != null && !htmlBody.isBlank();
			MimeMessageHelper helper = new MimeMessageHelper(message, multipart, StandardCharsets.UTF_8.name());

			if (overrideFrom != null) {
				if (overrideFrom.displayName() != null && !overrideFrom.displayName().isBlank()) {
					helper.setFrom(overrideFrom.address(), overrideFrom.displayName());
				}
				else {
					helper.setFrom(overrideFrom.address());
				}
			}
			else if (settings.fromName() != null && !settings.fromName().isBlank()) {
				helper.setFrom(settings.fromAddress(), EmailTemplateRenderer.sanitizeHeaderValue(settings.fromName()));
			}
			else {
				helper.setFrom(settings.fromAddress());
			}
			helper.setTo(toAddress.trim());
			helper.setSubject(safeSubject);
			if (multipart) {
				helper.setText(plainTextBody != null ? plainTextBody : "", htmlBody);
			}
			else {
				helper.setText(plainTextBody != null ? plainTextBody : "", false);
			}

			mailSender.send(message);
		}
		catch (MailException ex) {
			Throwable rootCause = ex.getMostSpecificCause();
			String detail = sanitizeErrorMessage(rootCause != null ? rootCause.getMessage() : ex.getMessage());
			log.warn(
					"Failed to deliver email for realm {} via {}:{} (starttls={}, ssl={}, auth={}): {} - {}",
					realmId,
					settings.host(),
					settings.port(),
					settings.starttlsEnabled(),
					settings.sslEnabled(),
					settings.username() != null && !settings.username().isBlank(),
					ex.getClass().getSimpleName(),
					detail
			);
			throw new EmailDeliveryException("Failed to deliver email via SMTP", ex);
		}
		catch (Exception ex) {
			log.warn("Failed to construct email message for realm {}: {}",
					realmId, ex.getClass().getSimpleName());
			throw new EmailDeliveryException("Failed to send email", ex);
		}
	}

	JavaMailSenderImpl createMailSender(RealmSmtpSettings settings) {
		JavaMailSenderImpl mailSender = new JavaMailSenderImpl();
		mailSender.setHost(settings.host());
		mailSender.setPort(settings.port());
		mailSender.setDefaultEncoding(StandardCharsets.UTF_8.name());

		String username = settings.username() != null ? settings.username().trim() : null;
		boolean hasAuth = username != null && !username.isEmpty();
		if (hasAuth) {
			mailSender.setUsername(username);
		}
		this.realmSmtpService.decryptPassword(settings)
				.map(String::trim)
				.filter(p -> !p.isEmpty())
				.ifPresent(mailSender::setPassword);

		boolean useSsl = settings.sslEnabled();
		boolean useStartTls = settings.starttlsEnabled() && !useSsl;

		Properties props = mailSender.getJavaMailProperties();
		props.put("mail.transport.protocol", "smtp");
		props.put("mail.smtp.auth", Boolean.toString(hasAuth));
		props.put("mail.smtp.starttls.enable", Boolean.toString(useStartTls));
		props.put("mail.smtp.starttls.required", Boolean.toString(useStartTls));
		props.put("mail.smtp.ssl.enable", Boolean.toString(useSsl));
		props.put("mail.smtp.ssl.checkserveridentity", "true");
		props.put("mail.smtp.connectiontimeout", DEFAULT_TIMEOUT_MS);
		props.put("mail.smtp.timeout", DEFAULT_TIMEOUT_MS);
		props.put("mail.smtp.writetimeout", DEFAULT_TIMEOUT_MS);
		return mailSender;
	}

	private static String sanitizeErrorMessage(String raw) {
		if (raw == null || raw.isBlank()) {
			return "no detail";
		}
		String singleLine = raw.replaceAll("[\\r\\n]+", " ").trim();
		return singleLine.length() > 300 ? singleLine.substring(0, 300) + "..." : singleLine;
	}

}
