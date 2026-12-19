package com.yigitucun.warden.email.infrastructure;

import java.nio.charset.StandardCharsets;
import java.util.Properties;
import java.util.UUID;

import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailSender;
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
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		if (!RealmSmtpService.isValidEmail(toAddress)) {
			throw new IllegalArgumentException("Recipient email address must be valid");
		}

		RealmSmtpSettings settings = this.realmSmtpService.findByRealmId(realmId)
				.filter(RealmSmtpSettings::enabled)
				.orElseThrow(() -> new EmailDeliveryException("SMTP is not enabled for this realm"));

		if (settings.host() == null || settings.host().isBlank()
				|| settings.fromAddress() == null || settings.fromAddress().isBlank()) {
			throw new EmailDeliveryException("SMTP configuration is incomplete for this realm");
		}

		JavaMailSenderImpl mailSender = createMailSender(settings);
		try {
			MimeMessage message = mailSender.createMimeMessage();
			boolean multipart = htmlBody != null && !htmlBody.isBlank();
			MimeMessageHelper helper = new MimeMessageHelper(message, multipart, StandardCharsets.UTF_8.name());

			if (settings.fromName() != null && !settings.fromName().isBlank()) {
				helper.setFrom(settings.fromAddress(), settings.fromName());
			}
			else {
				helper.setFrom(settings.fromAddress());
			}
			helper.setTo(toAddress.trim());
			helper.setSubject(subject != null ? subject : "");
			if (multipart) {
				helper.setText(plainTextBody != null ? plainTextBody : "", htmlBody);
			}
			else {
				helper.setText(plainTextBody != null ? plainTextBody : "", false);
			}

			mailSender.send(message);
		}
		catch (MailException ex) {
			log.warn("Failed to deliver email for realm {} via host {}: {}",
					realmId, settings.host(), ex.getClass().getSimpleName());
			throw new EmailDeliveryException("Failed to deliver email via SMTP", ex);
		}
		catch (Exception ex) {
			log.warn("Failed to construct email message for realm {}: {}",
					realmId, ex.getClass().getSimpleName());
			throw new EmailDeliveryException("Failed to send email", ex);
		}
	}

	private JavaMailSenderImpl createMailSender(RealmSmtpSettings settings) {
		JavaMailSenderImpl mailSender = new JavaMailSenderImpl();
		mailSender.setHost(settings.host());
		mailSender.setPort(settings.port());
		mailSender.setDefaultEncoding(StandardCharsets.UTF_8.name());

		if (settings.username() != null && !settings.username().isBlank()) {
			mailSender.setUsername(settings.username());
		}
		this.realmSmtpService.decryptPassword(settings).ifPresent(mailSender::setPassword);

		Properties props = mailSender.getJavaMailProperties();
		props.put("mail.transport.protocol", "smtp");
		boolean hasAuth = settings.username() != null && !settings.username().isBlank();
		props.put("mail.smtp.auth", Boolean.toString(hasAuth));
		props.put("mail.smtp.starttls.enable", Boolean.toString(settings.starttlsEnabled()));
		props.put("mail.smtp.ssl.enable", Boolean.toString(settings.sslEnabled()));
		props.put("mail.smtp.connectiontimeout", DEFAULT_TIMEOUT_MS);
		props.put("mail.smtp.timeout", DEFAULT_TIMEOUT_MS);
		props.put("mail.smtp.writetimeout", DEFAULT_TIMEOUT_MS);
		return mailSender;
	}

}
