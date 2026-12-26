package com.yigitucun.warden.email.infrastructure;

import java.nio.charset.StandardCharsets;
import java.util.Properties;

import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailTemplateRenderer;
import com.yigitucun.warden.email.application.EmailTransport;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailProviderType;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import jakarta.mail.internet.MimeMessage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.mail.MailException;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Component;

/**
 * SMTP transport handling both Custom SMTP and Amazon SES SMTP endpoints
 * ({@code email-smtp.<region>.amazonaws.com}).
 */
@Component
public class SmtpEmailSender implements EmailTransport {

	private static final Logger log = LoggerFactory.getLogger(SmtpEmailSender.class);
	private static final String DEFAULT_TIMEOUT_MS = "10000";

	private final RealmSmtpService realmSmtpService;

	public SmtpEmailSender(RealmSmtpService realmSmtpService) {
		this.realmSmtpService = realmSmtpService;
	}

	@Override
	public boolean supports(EmailProviderType providerType) {
		return providerType == EmailProviderType.SMTP || providerType == EmailProviderType.AMAZON_SES;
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
		if (settings.providerType() == EmailProviderType.AMAZON_SES) {
			try {
				RealmSmtpService.validateAwsRegion(settings.providerRegion());
			}
			catch (IllegalArgumentException ex) {
				throw new EmailDeliveryException("Amazon SES AWS region is invalid", ex);
			}
		}

		String effectiveHost = settings.effectiveSmtpHost();
		if (effectiveHost == null || effectiveHost.isBlank() || fromEmail == null || fromEmail.isBlank()) {
			log.warn(
					"Skipping email delivery for realm {} (provider={}): incomplete SMTP configuration (hostConfigured={}, fromConfigured={})",
					settings.realmId(),
					settings.providerType().name(),
					effectiveHost != null && !effectiveHost.isBlank(),
					fromEmail != null && !fromEmail.isBlank()
			);
			throw new EmailDeliveryException("SMTP configuration is incomplete for this realm");
		}

		boolean hasAuth = settings.username() != null && !settings.username().isBlank();
		JavaMailSenderImpl mailSender = createMailSender(settings);
		String secretToRedact = mailSender.getPassword();
		try {
			MimeMessage message = mailSender.createMimeMessage();
			boolean multipart = htmlBody != null && !htmlBody.isBlank();
			MimeMessageHelper helper = new MimeMessageHelper(message, multipart, StandardCharsets.UTF_8.name());

			if (fromName != null && !fromName.isBlank()) {
				helper.setFrom(fromEmail, EmailTemplateRenderer.sanitizeHeaderValue(fromName));
			}
			else {
				helper.setFrom(fromEmail);
			}
			helper.setTo(toAddress.trim());
			helper.setSubject(EmailTemplateRenderer.sanitizeHeaderValue(subject));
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
			String detail = sanitizeErrorMessage(rootCause != null ? rootCause.getMessage() : ex.getMessage(), secretToRedact);
			log.warn(
					"Failed to deliver email for realm {} via {}:{} (provider={}, starttls={}, ssl={}, auth={}): {} - {}",
					settings.realmId(),
					effectiveHost,
					settings.port(),
					settings.providerType().name(),
					settings.starttlsEnabled(),
					settings.sslEnabled(),
					hasAuth,
					ex.getClass().getSimpleName(),
					detail
			);
			throw new EmailDeliveryException("Failed to deliver email via SMTP", ex);
		}
		catch (Exception ex) {
			Throwable rootCause = rootCause(ex);
			String detail = sanitizeErrorMessage(rootCause.getMessage(), secretToRedact);
			log.warn(
					"Failed to send email for realm {} via {}:{} (provider={}, starttls={}, ssl={}, auth={}): {} (cause={}) - {}",
					settings.realmId(),
					effectiveHost,
					settings.port(),
					settings.providerType().name(),
					settings.starttlsEnabled(),
					settings.sslEnabled(),
					hasAuth,
					ex.getClass().getSimpleName(),
					rootCause.getClass().getSimpleName(),
					detail
			);
			throw new EmailDeliveryException("Failed to send email", ex);
		}
	}

	JavaMailSenderImpl createMailSender(RealmSmtpSettings settings) {
		JavaMailSenderImpl mailSender = new JavaMailSenderImpl();
		mailSender.setHost(settings.effectiveSmtpHost());
		mailSender.setPort(settings.port());
		mailSender.setDefaultEncoding(StandardCharsets.UTF_8.name());

		String username = settings.username() != null ? settings.username().trim() : null;
		boolean hasAuth = username != null && !username.isEmpty();
		if (hasAuth) {
			mailSender.setUsername(username);
			this.realmSmtpService.decryptPassword(settings)
					.map(String::trim)
					.filter(p -> !p.isEmpty())
					.ifPresent(mailSender::setPassword);
		}

		boolean useSsl = settings.sslEnabled();
		boolean useStartTls = settings.starttlsEnabled() && !useSsl;
		if (settings.providerType() == EmailProviderType.AMAZON_SES) {
			if (settings.port() == 465) {
				useSsl = true;
				useStartTls = false;
			}
			else {
				useSsl = false;
				useStartTls = true;
			}
		}

		Properties props = mailSender.getJavaMailProperties();
		props.put("mail.transport.protocol", "smtp");
		props.put("mail.smtp.auth", Boolean.toString(hasAuth));
		if (!hasAuth) {
			props.put("mail.smtp.sasl.enable", "false");
		}
		props.put("mail.smtp.starttls.enable", Boolean.toString(useStartTls));
		props.put("mail.smtp.starttls.required", Boolean.toString(useStartTls));
		props.put("mail.smtp.ssl.enable", Boolean.toString(useSsl));
		props.put("mail.smtp.ssl.checkserveridentity", "true");
		props.put("mail.smtp.connectiontimeout", DEFAULT_TIMEOUT_MS);
		props.put("mail.smtp.timeout", DEFAULT_TIMEOUT_MS);
		props.put("mail.smtp.writetimeout", DEFAULT_TIMEOUT_MS);
		return mailSender;
	}

	private static Throwable rootCause(Throwable ex) {
		Throwable current = ex;
		int depth = 0;
		while (current.getCause() != null && current.getCause() != current && depth < 10) {
			current = current.getCause();
			depth++;
		}
		return current;
	}

	private static String sanitizeErrorMessage(String raw, String secretToRedact) {
		if (raw == null || raw.isBlank()) {
			return "no detail";
		}
		String sanitized = raw;
		if (secretToRedact != null && !secretToRedact.isEmpty()) {
			sanitized = sanitized.replace(secretToRedact, "[REDACTED]");
		}
		String singleLine = sanitized.replaceAll("[\\r\\n]+", " ").trim();
		return singleLine.length() > 300 ? singleLine.substring(0, 300) + "..." : singleLine;
	}

}
