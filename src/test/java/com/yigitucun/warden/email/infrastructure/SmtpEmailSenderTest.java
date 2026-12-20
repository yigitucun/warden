package com.yigitucun.warden.email.infrastructure;

import java.time.Instant;
import java.util.Optional;
import java.util.Properties;
import java.util.UUID;

import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import org.junit.jupiter.api.Test;
import org.springframework.mail.javamail.JavaMailSenderImpl;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SmtpEmailSenderTest {

	private final RealmSmtpService realmSmtpService = mock(RealmSmtpService.class);
	private final SmtpEmailSender sender = new SmtpEmailSender(realmSmtpService);

	@Test
	void configuresStartTlsWithAuthAndTrimsCredentials() {
		RealmSmtpSettings settings = new RealmSmtpSettings(
				UUID.randomUUID(),
				true,
				"smtp.gmail.com",
				587,
				"  user@gmail.com  ",
				"encrypted-value",
				"user@gmail.com",
				"Warden",
				true,
				false,
				Instant.now()
		);
		when(realmSmtpService.decryptPassword(settings)).thenReturn(Optional.of("  abcd efgh ijkl mnop  "));

		JavaMailSenderImpl mailSender = sender.createMailSender(settings);

		assertThat(mailSender.getHost()).isEqualTo("smtp.gmail.com");
		assertThat(mailSender.getPort()).isEqualTo(587);
		assertThat(mailSender.getUsername()).isEqualTo("user@gmail.com");
		assertThat(mailSender.getPassword()).isEqualTo("abcd efgh ijkl mnop");

		Properties props = mailSender.getJavaMailProperties();
		assertThat(props.getProperty("mail.smtp.auth")).isEqualTo("true");
		assertThat(props.getProperty("mail.smtp.starttls.enable")).isEqualTo("true");
		assertThat(props.getProperty("mail.smtp.starttls.required")).isEqualTo("true");
		assertThat(props.getProperty("mail.smtp.ssl.enable")).isEqualTo("false");
		assertThat(props.getProperty("mail.smtp.ssl.checkserveridentity")).isEqualTo("true");
	}

	@Test
	void disablesStartTlsWhenImplicitSslIsEnabled() {
		RealmSmtpSettings settings = new RealmSmtpSettings(
				UUID.randomUUID(),
				true,
				"smtp.gmail.com",
				465,
				"user@gmail.com",
				"encrypted-value",
				"user@gmail.com",
				"Warden",
				true,
				true,
				Instant.now()
		);
		when(realmSmtpService.decryptPassword(settings)).thenReturn(Optional.of("app-password"));

		JavaMailSenderImpl mailSender = sender.createMailSender(settings);
		Properties props = mailSender.getJavaMailProperties();

		assertThat(props.getProperty("mail.smtp.ssl.enable")).isEqualTo("true");
		assertThat(props.getProperty("mail.smtp.starttls.enable")).isEqualTo("false");
		assertThat(props.getProperty("mail.smtp.starttls.required")).isEqualTo("false");
	}

}
