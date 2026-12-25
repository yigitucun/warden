package com.yigitucun.warden.attackprotection.application;

import java.util.UUID;

import com.yigitucun.warden.attackprotection.application.BreachedPasswordService.BreachedPasswordEvaluation;
import com.yigitucun.warden.attackprotection.application.BreachedPasswordService.HibpConnectivityResult;
import com.yigitucun.warden.attackprotection.domain.HibpAction;
import com.yigitucun.warden.attackprotection.domain.HibpFlow;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.email.application.EmailRecipient;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.client.ExpectedCount.once;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withException;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class BreachedPasswordServiceTest {

	private static final UUID REALM_ID = UUID.randomUUID();
	// SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
	private static final String PASSWORD_PREFIX = "5BAA6";
	private static final String PASSWORD_SUFFIX = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

	@Test
	void disabledHibpSkipsExternalCallWhilePreservingActionAndFlows() {
		AttackProtectionSettingsService settingsService = mock(AttackProtectionSettingsService.class);
		SecurityEventRecorder recorder = mock(SecurityEventRecorder.class);
		RestClient.Builder builder = RestClient.builder();
		MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
		BreachedPasswordService service = new BreachedPasswordService(settingsService, recorder, builder.build());

		RealmAttackProtection disabled = settings(false, HibpAction.BLOCK, true, true, true, true);
		assertThat(disabled.hibpAction()).isEqualTo(HibpAction.BLOCK);
		when(settingsService.getOrDefaults(REALM_ID)).thenReturn(disabled);

		BreachedPasswordEvaluation result = service.evaluate(REALM_ID, "password", HibpFlow.SIGNUP);

		assertThat(result).isEqualTo(BreachedPasswordEvaluation.ALLOWED);
		server.verify();
		verifyNoInteractions(recorder);
	}

	@Test
	void perFlowToggleSkipsUnprotectedFlowAndChecksProtectedFlow() {
		AttackProtectionSettingsService settingsService = mock(AttackProtectionSettingsService.class);
		SecurityEventRecorder recorder = mock(SecurityEventRecorder.class);
		RestClient.Builder builder = RestClient.builder();
		MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
		BreachedPasswordService service = new BreachedPasswordService(settingsService, recorder, builder.build());

		when(settingsService.getOrDefaults(REALM_ID))
				.thenReturn(settings(true, HibpAction.BLOCK, false, true, false, true));

		assertThat(service.evaluate(REALM_ID, "password", HibpFlow.SIGNUP))
				.isEqualTo(BreachedPasswordEvaluation.ALLOWED);
		assertThat(service.evaluate(REALM_ID, "password", HibpFlow.PASSWORD_CHANGE))
				.isEqualTo(BreachedPasswordEvaluation.ALLOWED);
		assertThat(service.evaluate(REALM_ID, "password", "login"))
				.isEqualTo(BreachedPasswordEvaluation.ALLOWED);
		server.verify();

		server.expect(once(), requestTo("https://api.pwnedpasswords.com/range/" + PASSWORD_PREFIX))
				.andRespond(withSuccess(PASSWORD_SUFFIX + ":12\r\n", MediaType.TEXT_PLAIN));
		assertThat(service.evaluate(REALM_ID, "password", HibpFlow.PASSWORD_RESET))
				.isEqualTo(BreachedPasswordEvaluation.BLOCKED);
		verify(recorder).recordEvent(REALM_ID, SecurityEventType.BREACHED_PASSWORD_BLOCK, "", "password_reset");
		server.verify();
	}

	@Test
	void blockActionDetectsBreachSendsPaddingHeaderAndCachesPrefix() {
		AttackProtectionSettingsService settingsService = mock(AttackProtectionSettingsService.class);
		SecurityEventRecorder recorder = mock(SecurityEventRecorder.class);
		RestClient.Builder builder = RestClient.builder();
		MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
		BreachedPasswordService service = new BreachedPasswordService(settingsService, recorder, builder.build());

		when(settingsService.getOrDefaults(REALM_ID))
				.thenReturn(settings(true, HibpAction.BLOCK, true, true, true, true));

		String body = "003D68EB55068C33ACE09247EE4C639306B:3\r\n"
				+ PASSWORD_SUFFIX + ":9545824\r\n";

		server.expect(once(), requestTo("https://api.pwnedpasswords.com/range/" + PASSWORD_PREFIX))
				.andExpect(method(HttpMethod.GET))
				.andExpect(header("Add-Padding", "true"))
				.andExpect(header("User-Agent", "Warden"))
				.andRespond(withSuccess(body, MediaType.TEXT_PLAIN));

		BreachedPasswordEvaluation first = service.evaluate(REALM_ID, "password", HibpFlow.SIGNUP);
		BreachedPasswordEvaluation second = service.evaluate(REALM_ID, "password", HibpFlow.SIGNUP);

		assertThat(first).isEqualTo(BreachedPasswordEvaluation.BLOCKED);
		assertThat(second).isEqualTo(BreachedPasswordEvaluation.BLOCKED);
		server.verify();
		verify(recorder, org.mockito.Mockito.times(2))
				.recordEvent(REALM_ID, SecurityEventType.BREACHED_PASSWORD_BLOCK, "", "signup");
	}

	@Test
	void warnActionReturnsWarnAndEmitsWarningEvent() {
		AttackProtectionSettingsService settingsService = mock(AttackProtectionSettingsService.class);
		SecurityEventRecorder recorder = mock(SecurityEventRecorder.class);
		RestClient.Builder builder = RestClient.builder();
		MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
		BreachedPasswordService service = new BreachedPasswordService(settingsService, recorder, builder.build());

		when(settingsService.getOrDefaults(REALM_ID))
				.thenReturn(settings(true, HibpAction.WARN, true, true, true, true));

		server.expect(once(), requestTo("https://api.pwnedpasswords.com/range/" + PASSWORD_PREFIX))
				.andExpect(header("Add-Padding", "true"))
				.andRespond(withSuccess(PASSWORD_SUFFIX + ":42\r\n", MediaType.TEXT_PLAIN));

		BreachedPasswordEvaluation result = service.evaluate(REALM_ID, "password", HibpFlow.PASSWORD_CHANGE);

		assertThat(result).isEqualTo(BreachedPasswordEvaluation.WARN);
		verify(recorder).recordEvent(REALM_ID, SecurityEventType.BREACHED_PASSWORD_WARN, "", "password_change");
		server.verify();
	}

	@Test
	void ignoresPaddingEntriesWithZeroCount() {
		AttackProtectionSettingsService settingsService = mock(AttackProtectionSettingsService.class);
		SecurityEventRecorder recorder = mock(SecurityEventRecorder.class);
		RestClient.Builder builder = RestClient.builder();
		MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
		BreachedPasswordService service = new BreachedPasswordService(settingsService, recorder, builder.build());

		when(settingsService.getOrDefaults(REALM_ID))
				.thenReturn(settings(true, HibpAction.BLOCK, true, true, true, true));

		String body = PASSWORD_SUFFIX + ":0\r\n"
				+ "003D68EB55068C33ACE09247EE4C639306B:0\r\n";

		server.expect(once(), requestTo("https://api.pwnedpasswords.com/range/" + PASSWORD_PREFIX))
				.andRespond(withSuccess(body, MediaType.TEXT_PLAIN));

		BreachedPasswordEvaluation result = service.evaluate(REALM_ID, "password", HibpFlow.SIGNUP);

		assertThat(result).isEqualTo(BreachedPasswordEvaluation.ALLOWED);
		verify(recorder, never()).recordEvent(REALM_ID, SecurityEventType.BREACHED_PASSWORD_BLOCK, "", "signup");
		server.verify();
	}

	@Test
	void timeoutObeysFailOpenAndFailClosed() {
		AttackProtectionSettingsService settingsService = mock(AttackProtectionSettingsService.class);
		SecurityEventRecorder recorder = mock(SecurityEventRecorder.class);
		RestClient.Builder builder = RestClient.builder();
		MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
		BreachedPasswordService service = new BreachedPasswordService(settingsService, recorder, builder.build());

		when(settingsService.getOrDefaults(REALM_ID))
				.thenReturn(settings(true, HibpAction.BLOCK, true, true, true, true));
		server.expect(once(), requestTo("https://api.pwnedpasswords.com/range/" + PASSWORD_PREFIX))
				.andRespond(withException(new java.io.IOException("timeout")));
		assertThat(service.evaluate(REALM_ID, "password", HibpFlow.SIGNUP))
				.isEqualTo(BreachedPasswordEvaluation.ALLOWED);
		server.verify();

		server.reset();
		when(settingsService.getOrDefaults(REALM_ID))
				.thenReturn(settings(true, HibpAction.BLOCK, true, true, true, false));
		server.expect(once(), requestTo("https://api.pwnedpasswords.com/range/" + PASSWORD_PREFIX))
				.andRespond(withException(new java.io.IOException("timeout")));
		assertThat(service.evaluate(REALM_ID, "password", HibpFlow.SIGNUP))
				.isEqualTo(BreachedPasswordEvaluation.UNAVAILABLE_FAIL_CLOSED);
		server.verify();
	}

	@Test
	void testConnectionQueries5BAA6Prefix() {
		AttackProtectionSettingsService settingsService = mock(AttackProtectionSettingsService.class);
		SecurityEventRecorder recorder = mock(SecurityEventRecorder.class);
		RestClient.Builder builder = RestClient.builder();
		MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
		BreachedPasswordService service = new BreachedPasswordService(settingsService, recorder, builder.build());

		server.expect(once(), requestTo("https://api.pwnedpasswords.com/range/5BAA6"))
				.andExpect(header("Add-Padding", "true"))
				.andExpect(header("User-Agent", "Warden"))
				.andRespond(withSuccess(PASSWORD_SUFFIX + ":100\r\n"
						+ "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n", MediaType.TEXT_PLAIN));

		HibpConnectivityResult result = service.testConnection(2000);

		assertThat(result.reachable()).isTrue();
		assertThat(result.matchCount()).isEqualTo(1);
		assertThat(result.errorCode()).isNull();
		server.verify();
	}

	@Test
	void triggersPasswordBreachAlertNotificationOnWarnAndBlock() {
		AttackProtectionSettingsService settingsService = mock(AttackProtectionSettingsService.class);
		SecurityEventRecorder recorder = mock(SecurityEventRecorder.class);
		EmailTemplateService emailTemplateService = mock(EmailTemplateService.class);
		RestClient.Builder builder = RestClient.builder();
		MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
		BreachedPasswordService service = new BreachedPasswordService(
				settingsService, recorder, emailTemplateService, builder.build());

		EmailRecipient recipient = new EmailRecipient("alice@example.test", "alice", "Alice", "Doe");
		when(settingsService.getOrDefaults(REALM_ID))
				.thenReturn(settings(true, HibpAction.WARN, true, true, true, true));
		server.expect(once(), requestTo("https://api.pwnedpasswords.com/range/" + PASSWORD_PREFIX))
				.andRespond(withSuccess(PASSWORD_SUFFIX + ":50\r\n", MediaType.TEXT_PLAIN));

		assertThat(service.evaluate(REALM_ID, "password", HibpFlow.PASSWORD_CHANGE, "spa-client", recipient))
				.isEqualTo(BreachedPasswordEvaluation.WARN);
		verify(emailTemplateService).sendSecurityNotificationAsync(
				eq(REALM_ID),
				eq(EmailTemplateKey.PASSWORD_BREACH_ALERT),
				eq(recipient),
				eq("spa-client"),
				anyMap()
		);
		server.verify();
	}

	private static RealmAttackProtection settings(
			boolean enabled,
			HibpAction action,
			boolean protectSignup,
			boolean protectReset,
			boolean protectChange,
			boolean failOpen
	) {
		return RealmAttackProtection.defaults(REALM_ID).withHibp(
				enabled, action, protectSignup, protectReset, protectChange, 2000, failOpen, null);
	}

}
