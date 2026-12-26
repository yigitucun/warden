package com.yigitucun.warden.email.infrastructure;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailTransport;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailProviderType;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class RoutingEmailSenderTest {

	@Test
	void passesFromEmailAndDisplayNameInCorrectOrderForPlainFromAddress() {
		UUID realmId = UUID.randomUUID();
		RealmSmtpService smtpService = mock(RealmSmtpService.class);
		EmailTransport transport = mock(EmailTransport.class);
		when(transport.supports(EmailProviderType.SMTP)).thenReturn(true);

		RealmSmtpSettings settings = new RealmSmtpSettings(
				realmId,
				true,
				EmailProviderType.SMTP,
				null,
				null,
				null,
				"mailpit",
				1025,
				null,
				null,
				"noreply@warden.local",
				"Warden Local",
				false,
				false,
				Instant.now()
		);
		when(smtpService.getOrDefaults(realmId)).thenReturn(settings);

		RoutingEmailSender sender = new RoutingEmailSender(smtpService, List.of(transport));
		sender.send(realmId, "verify@example.com", "Test", "Plain body", "<p>HTML body</p>");

		verify(transport).send(
				settings,
				"noreply@warden.local",
				"Warden Local",
				"verify@example.com",
				"Test",
				"Plain body",
				"<p>HTML body</p>"
		);
	}

	@Test
	void passesNullDisplayNameWhenFromNameIsBlankAndSupportsHeaderOverride() {
		UUID realmId = UUID.randomUUID();
		RealmSmtpService smtpService = mock(RealmSmtpService.class);
		EmailTransport transport = mock(EmailTransport.class);
		when(transport.supports(EmailProviderType.SMTP)).thenReturn(true);

		RealmSmtpSettings settings = new RealmSmtpSettings(
				realmId,
				true,
				EmailProviderType.SMTP,
				null,
				null,
				null,
				"mailpit",
				1025,
				null,
				null,
				"noreply@warden.local",
				null,
				false,
				false,
				Instant.now()
		);
		when(smtpService.getOrDefaults(realmId)).thenReturn(settings);

		RoutingEmailSender sender = new RoutingEmailSender(smtpService, List.of(transport));
		sender.send(realmId, "verify@example.com", "Test", "Plain", null);
		verify(transport).send(settings, "noreply@warden.local", null, "verify@example.com", "Test", "Plain", null);

		sender.send(realmId, "Custom Sender <alerts@warden.local>", "verify@example.com", "Alert", "Body", null);
		verify(transport).send(settings, "alerts@warden.local", "Custom Sender", "verify@example.com", "Alert", "Body", null);
	}

	@Test
	void rejectsWhenEmailProviderIsDisabled() {
		UUID realmId = UUID.randomUUID();
		RealmSmtpService smtpService = mock(RealmSmtpService.class);
		EmailTransport transport = mock(EmailTransport.class);
		when(smtpService.getOrDefaults(realmId)).thenReturn(RealmSmtpSettings.defaults(realmId));

		RoutingEmailSender sender = new RoutingEmailSender(smtpService, List.of(transport));
		assertThatThrownBy(() -> sender.send(realmId, "verify@example.com", "Test", "Plain", null))
				.isInstanceOf(EmailDeliveryException.class)
				.hasMessageContaining("not enabled");
	}

}
