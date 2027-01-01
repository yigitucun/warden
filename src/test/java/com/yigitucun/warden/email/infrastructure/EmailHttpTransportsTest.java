package com.yigitucun.warden.email.infrastructure;

import java.net.SocketTimeoutException;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailProviderType;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withException;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class EmailHttpTransportsTest {

	private static final UUID REALM_ID = UUID.fromString("00000000-0000-0000-0000-0000000000ee");
	private static final String API_KEY = "re_secret_do_not_leak_12345";

	@Test
	void resendPostsBearerJsonAndRedactsApiKeyOnError() {
		RealmSmtpService smtpService = mock(RealmSmtpService.class);
		when(smtpService.decryptApiKey(any())).thenReturn(Optional.of(API_KEY));

		RestClient.Builder builder = RestClient.builder();
		MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
		ResendEmailTransport transport = new ResendEmailTransport(smtpService, builder.build());

		RealmSmtpSettings settings = settings(EmailProviderType.RESEND, null, null, 587);

		server.expect(requestTo(ResendEmailTransport.API_URL))
				.andExpect(method(HttpMethod.POST))
				.andExpect(header(HttpHeaders.AUTHORIZATION, "Bearer " + API_KEY))
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
				.andExpect(content().string(containsString("\"from\":\"Warden <no-reply@example.test>\"")))
				.andExpect(content().string(containsString("\"to\":[\"alice@example.test\"]")))
				.andRespond(withSuccess("{\"id\":\"msg_1\"}", MediaType.APPLICATION_JSON));
		transport.send(settings, "no-reply@example.test", "Warden", "alice@example.test", "Hello\r\nBcc:evil", "Text", "<p>Html</p>");
		server.verify();
		server.reset();

		server.expect(requestTo(ResendEmailTransport.API_URL))
				.andRespond(withStatus(HttpStatus.UNAUTHORIZED).body("bad key " + API_KEY));
		assertThatThrownBy(() -> transport.send(settings, "no-reply@example.test", "Warden", "alice@example.test", "Hi", "Text", null))
				.isInstanceOf(EmailDeliveryException.class)
				.hasMessageContaining("HTTP 401")
				.hasMessageNotContaining(API_KEY);
		server.verify();
		server.reset();

		server.expect(requestTo(ResendEmailTransport.API_URL))
				.andRespond(withException(new SocketTimeoutException("timeout")));
		assertThatThrownBy(() -> transport.send(settings, "no-reply@example.test", "Warden", "alice@example.test", "Hi", "Text", null))
				.isInstanceOf(EmailDeliveryException.class)
				.hasMessageNotContaining(API_KEY);

		server.verify();
	}

	@Test
	void sendGridRoutesGlobalAndEuEndpoints() {
		RealmSmtpService smtpService = mock(RealmSmtpService.class);
		when(smtpService.decryptApiKey(any())).thenReturn(Optional.of(API_KEY));

		RestClient.Builder builder = RestClient.builder();
		MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
		SendGridEmailTransport transport = new SendGridEmailTransport(smtpService, builder.build());

		server.expect(requestTo(SendGridEmailTransport.GLOBAL_API_URL))
				.andExpect(header(HttpHeaders.AUTHORIZATION, "Bearer " + API_KEY))
				.andExpect(content().string(containsString("\"personalizations\"")))
				.andRespond(withStatus(HttpStatus.ACCEPTED));
		transport.send(settings(EmailProviderType.SENDGRID, "global", null, 587),
				"no-reply@example.test", "Warden", "alice@example.test", "Subject", "Body", "<p>Body</p>");
		server.verify();
		server.reset();

		server.expect(requestTo(SendGridEmailTransport.EU_API_URL))
				.andExpect(header(HttpHeaders.AUTHORIZATION, "Bearer " + API_KEY))
				.andRespond(withStatus(HttpStatus.ACCEPTED));
		transport.send(settings(EmailProviderType.SENDGRID, "eu", null, 587),
				"no-reply@example.test", null, "alice@example.test", "Subject", "Body", null);

		server.verify();
	}

	@Test
	void mailgunRoutesUsAndEuAndRejectsInvalidDomain() {
		RealmSmtpService smtpService = mock(RealmSmtpService.class);
		when(smtpService.decryptApiKey(any())).thenReturn(Optional.of(API_KEY));

		RestClient.Builder builder = RestClient.builder();
		MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
		MailgunEmailTransport transport = new MailgunEmailTransport(smtpService, builder.build());

		server.expect(requestTo("https://api.mailgun.net/v3/mg.example.test/messages"))
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_FORM_URLENCODED))
				.andExpect(header(HttpHeaders.AUTHORIZATION, containsString("Basic ")))
				.andRespond(withSuccess("{\"id\":\"ok\"}", MediaType.APPLICATION_JSON));
		transport.send(settings(EmailProviderType.MAILGUN, "us", "mg.example.test", 587),
				"no-reply@example.test", "Warden", "alice@example.test", "Hi", "Text", "<p>Hi</p>");
		server.verify();
		server.reset();

		server.expect(requestTo("https://api.eu.mailgun.net/v3/mg.example.eu/messages"))
				.andRespond(withSuccess("{\"id\":\"ok\"}", MediaType.APPLICATION_JSON));
		transport.send(settings(EmailProviderType.MAILGUN, "eu", "mg.example.eu", 587),
				"no-reply@example.test", "Warden", "alice@example.test", "Hi", "Text", null);

		assertThatThrownBy(() -> transport.send(
				settings(EmailProviderType.MAILGUN, "us", "evil.com/../../admin#x", 587),
				"no-reply@example.test", "Warden", "alice@example.test", "Hi", "Text", null))
				.isInstanceOf(EmailDeliveryException.class)
				.hasMessageContaining("domain");

		server.verify();
	}

	@Test
	void amazonSesMapsRegionAndValidatesRegionFormat() {
		RealmSmtpService smtpService = mock(RealmSmtpService.class);
		when(smtpService.decryptPassword(any())).thenReturn(Optional.of("ses-smtp-pass"));

		SmtpEmailSender sender = new SmtpEmailSender(smtpService);
		RealmSmtpSettings ses587 = settings(EmailProviderType.AMAZON_SES, "eu-central-1", null, 587);
		assertThat(ses587.effectiveSmtpHost()).isEqualTo("email-smtp.eu-central-1.amazonaws.com");
		JavaMailSenderImpl mail587 = sender.createMailSender(ses587);
		assertThat(mail587.getHost()).isEqualTo("email-smtp.eu-central-1.amazonaws.com");
		assertThat(mail587.getJavaMailProperties().getProperty("mail.smtp.starttls.enable")).isEqualTo("true");
		assertThat(mail587.getJavaMailProperties().getProperty("mail.smtp.ssl.enable")).isEqualTo("false");

		RealmSmtpSettings ses465 = settings(EmailProviderType.AMAZON_SES, "us-east-1", null, 465);
		JavaMailSenderImpl mail465 = sender.createMailSender(ses465);
		assertThat(mail465.getHost()).isEqualTo("email-smtp.us-east-1.amazonaws.com");
		assertThat(mail465.getJavaMailProperties().getProperty("mail.smtp.ssl.enable")).isEqualTo("true");
		assertThat(mail465.getJavaMailProperties().getProperty("mail.smtp.starttls.enable")).isEqualTo("false");

		assertThatThrownBy(() -> RealmSmtpService.validateAwsRegion("eu-central-1.evil.com"))
				.isInstanceOf(IllegalArgumentException.class);
		RealmSmtpSettings tamperedSes = settings(EmailProviderType.AMAZON_SES, "eu-central-1.evil.com", null, 587);
		assertThatThrownBy(() -> sender.send(tamperedSes, "no-reply@example.test", "Warden", "alice@example.test", "Hi", "Text", null))
				.isInstanceOf(EmailDeliveryException.class)
				.hasMessageContaining("region");
		assertThatThrownBy(() -> RealmSmtpService.validateMailgunDomain("mg.example.com@evil.com"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThat(RealmSmtpService.isValidFromAddress("Warden <no-reply@example.test>")).isTrue();
		assertThat(RealmSmtpService.isValidFromAddress("no-reply@example.test\r\nX-Evil:1")).isFalse();
	}

	@Test
	void sharedHttpTransportSupportEnforcesMissingApiKeyAndSanitizesErrors() {
		RealmSmtpService smtpService = mock(RealmSmtpService.class);
		when(smtpService.decryptApiKey(any())).thenReturn(Optional.empty());

		RestClient client = RestClient.builder().build();
		ResendEmailTransport resend = new ResendEmailTransport(smtpService, client);
		SendGridEmailTransport sendGrid = new SendGridEmailTransport(smtpService, client);
		MailgunEmailTransport mailgun = new MailgunEmailTransport(smtpService, client);

		assertThatThrownBy(() -> resend.send(settings(EmailProviderType.RESEND, null, null, 587),
				"no-reply@example.test", "Warden", "alice@example.test", "Hi", "Text", null))
				.isInstanceOf(EmailDeliveryException.class)
				.hasMessageContaining("Resend API key");
		assertThatThrownBy(() -> sendGrid.send(settings(EmailProviderType.SENDGRID, "global", null, 587),
				"no-reply@example.test", "Warden", "alice@example.test", "Hi", "Text", null))
				.isInstanceOf(EmailDeliveryException.class)
				.hasMessageContaining("SendGrid API key");
		assertThatThrownBy(() -> mailgun.send(settings(EmailProviderType.MAILGUN, "us", "mg.example.test", 587),
				"no-reply@example.test", "Warden", "alice@example.test", "Hi", "Text", null))
				.isInstanceOf(EmailDeliveryException.class)
				.hasMessageContaining("Mailgun API key");

		assertThat(AbstractHttpEmailTransport.sanitizeErrorMessage(null, API_KEY)).isEqualTo("no detail");
		assertThat(AbstractHttpEmailTransport.sanitizeErrorMessage("  \r\n ", API_KEY)).isEqualTo("no detail");
		assertThat(AbstractHttpEmailTransport.sanitizeErrorMessage("line1\r\nsecret=" + API_KEY + "\nline2", API_KEY))
				.isEqualTo("line1 secret=[REDACTED] line2");
		String veryLong = "x".repeat(350);
		assertThat(AbstractHttpEmailTransport.sanitizeErrorMessage(veryLong, API_KEY))
				.hasSize(303)
				.endsWith("...");
	}

	private static RealmSmtpSettings settings(EmailProviderType type, String region, String domain, int port) {
		return new RealmSmtpSettings(
				REALM_ID,
				true,
				type,
				region,
				domain,
				type.isHttpApi() ? "v1:encrypted-api-key" : null,
				type == EmailProviderType.SMTP ? "smtp.example.test" : null,
				port,
				type.isSmtp() ? "smtp-user" : null,
				type.isSmtp() ? "v1:encrypted-pass" : null,
				"no-reply@example.test",
				"Warden",
				true,
				false,
				Instant.now()
		);
	}

}
