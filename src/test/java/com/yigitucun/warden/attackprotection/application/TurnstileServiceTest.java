package com.yigitucun.warden.attackprotection.application;

import java.io.IOException;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.application.TurnstileService.TurnstileVerificationResult;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.attackprotection.domain.TurnstilePolicy;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.client.ExpectedCount.once;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withException;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class TurnstileServiceTest {

	private static final UUID REALM_ID = UUID.randomUUID();
	private static final String SITE_KEY = "0x4AAAAAAA-test-site-key";
	private static final String SECRET = "0x4AAAAAAA-super-secret-value";

	@Test
	void validTokenWithMatchingActionIsAllowed() {
		AttackProtectionSettingsService settingsService = mock(AttackProtectionSettingsService.class);
		AttackProtectionPolicyService policyService = mock(AttackProtectionPolicyService.class);
		SecurityEventRecorder recorder = mock(SecurityEventRecorder.class);
		RestClient.Builder builder = RestClient.builder();
		MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
		TurnstileService service = new TurnstileService(settingsService, policyService, recorder, builder.build());

		RealmAttackProtection cfg = configured(true);
		when(policyService.isTurnstileRequired(REALM_ID, TurnstileFlow.LOGIN, "203.0.113.10", "alice")).thenReturn(true);
		when(settingsService.getOrDefaults(REALM_ID)).thenReturn(cfg);
		when(settingsService.decryptTurnstileSecret(cfg)).thenReturn(Optional.of(SECRET));

		server.expect(once(), requestTo(TurnstileService.SITEVERIFY_URL))
				.andExpect(method(HttpMethod.POST))
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_FORM_URLENCODED))
				.andExpect(content().string(org.hamcrest.Matchers.containsString("response=valid-token")))
				.andExpect(content().string(org.hamcrest.Matchers.containsString("remoteip=203.0.113.10")))
				.andRespond(withSuccess(
						"{\"success\":true,\"action\":\"login\",\"hostname\":\"warden.example.com\"}",
						MediaType.APPLICATION_JSON
				));

		TurnstileVerificationResult result = service.verifyIfRequired(
				REALM_ID, TurnstileFlow.LOGIN, "valid-token", "203.0.113.10", "alice");

		assertThat(result.allowed()).isTrue();
		assertThat(result.failureReason()).isNull();
		verify(recorder, never()).recordEvent(any(), any(), any(), any());
		server.verify();
	}

	@Test
	void missingTokenAlwaysFailsWithoutCallingUpstream() {
		AttackProtectionSettingsService settingsService = mock(AttackProtectionSettingsService.class);
		AttackProtectionPolicyService policyService = mock(AttackProtectionPolicyService.class);
		SecurityEventRecorder recorder = mock(SecurityEventRecorder.class);
		RestClient.Builder builder = RestClient.builder();
		MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
		TurnstileService service = new TurnstileService(settingsService, policyService, recorder, builder.build());

		when(policyService.isTurnstileRequired(REALM_ID, TurnstileFlow.LOGIN, "203.0.113.10", "alice")).thenReturn(true);

		TurnstileVerificationResult result = service.verifyIfRequired(
				REALM_ID, TurnstileFlow.LOGIN, "   ", "203.0.113.10", "alice");

		assertThat(result.allowed()).isFalse();
		assertThat(result.failureReason()).isEqualTo("missing_token");
		verify(recorder).recordEvent(REALM_ID, SecurityEventType.BOT_CHECK_FAILURE, "", "login");
		server.verify();
	}

	@Test
	void invalidTokenAndActionMismatchAreRejected() {
		AttackProtectionSettingsService settingsService = mock(AttackProtectionSettingsService.class);
		AttackProtectionPolicyService policyService = mock(AttackProtectionPolicyService.class);
		SecurityEventRecorder recorder = mock(SecurityEventRecorder.class);
		RestClient.Builder builder = RestClient.builder();
		MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
		TurnstileService service = new TurnstileService(settingsService, policyService, recorder, builder.build());

		RealmAttackProtection cfg = configured(false);
		when(policyService.isTurnstileRequired(REALM_ID, TurnstileFlow.SIGNUP, "203.0.113.10", "alice")).thenReturn(true);
		when(settingsService.getOrDefaults(REALM_ID)).thenReturn(cfg);
		when(settingsService.decryptTurnstileSecret(cfg)).thenReturn(Optional.of(SECRET));

		server.expect(once(), requestTo(TurnstileService.SITEVERIFY_URL))
				.andRespond(withSuccess("{\"success\":false,\"error-codes\":[\"invalid-input-response\"]}",
						MediaType.APPLICATION_JSON));
		TurnstileVerificationResult failed = service.verifyIfRequired(
				REALM_ID, TurnstileFlow.SIGNUP, "bad-token", "203.0.113.10", "alice");
		assertThat(failed.allowed()).isFalse();
		assertThat(failed.failureReason()).isEqualTo("verification_failed");
		server.verify();

		server.reset();
		server.expect(once(), requestTo(TurnstileService.SITEVERIFY_URL))
				.andRespond(withSuccess("{\"success\":true,\"action\":\"login\"}", MediaType.APPLICATION_JSON));
		TurnstileVerificationResult mismatch = service.verifyIfRequired(
				REALM_ID, TurnstileFlow.SIGNUP, "wrong-action-token", "203.0.113.10", "alice");
		assertThat(mismatch.allowed()).isFalse();
		assertThat(mismatch.failureReason()).isEqualTo("action_mismatch");
		server.verify();

		verify(recorder, org.mockito.Mockito.times(2))
				.recordEvent(REALM_ID, SecurityEventType.BOT_CHECK_FAILURE, "", "signup");
	}

	@Test
	void timeoutObeysFailOpenAndFailClosed() {
		AttackProtectionSettingsService settingsService = mock(AttackProtectionSettingsService.class);
		AttackProtectionPolicyService policyService = mock(AttackProtectionPolicyService.class);
		SecurityEventRecorder recorder = mock(SecurityEventRecorder.class);
		RestClient.Builder builder = RestClient.builder();
		MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
		TurnstileService service = new TurnstileService(settingsService, policyService, recorder, builder.build());

		when(policyService.isTurnstileRequired(REALM_ID, TurnstileFlow.LOGIN, "203.0.113.10", "alice")).thenReturn(true);

		RealmAttackProtection failOpen = configured(true);
		when(settingsService.getOrDefaults(REALM_ID)).thenReturn(failOpen);
		when(settingsService.decryptTurnstileSecret(failOpen)).thenReturn(Optional.of(SECRET));
		server.expect(once(), requestTo(TurnstileService.SITEVERIFY_URL))
				.andRespond(withException(new IOException("timed out")));
		assertThat(service.verifyIfRequired(REALM_ID, TurnstileFlow.LOGIN, "tok", "203.0.113.10", "alice").allowed())
				.isTrue();
		server.verify();

		server.reset();
		RealmAttackProtection failClosed = configured(false);
		when(settingsService.getOrDefaults(REALM_ID)).thenReturn(failClosed);
		when(settingsService.decryptTurnstileSecret(failClosed)).thenReturn(Optional.of(SECRET));
		server.expect(once(), requestTo(TurnstileService.SITEVERIFY_URL))
				.andRespond(withException(new IOException("timed out")));
		TurnstileVerificationResult rejected = service.verifyIfRequired(
				REALM_ID, TurnstileFlow.LOGIN, "tok", "203.0.113.10", "alice");
		assertThat(rejected.allowed()).isFalse();
		assertThat(rejected.failureReason()).isEqualTo("upstream_error");
		server.verify();
	}

	@Test
	void secretIsRedactedInDomainToString() {
		RealmAttackProtection cfg = configured(true);
		assertThat(cfg.toString()).doesNotContain("v1:encrypted-secret");
		assertThat(cfg.toString()).contains("[REDACTED]");
	}

	private static RealmAttackProtection configured(boolean failOpen) {
		return RealmAttackProtection.defaults(REALM_ID).withTurnstile(
				true,
				SITE_KEY,
				"v1:encrypted-secret",
				"",
				TurnstilePolicy.ALWAYS,
				TurnstilePolicy.ALWAYS,
				TurnstilePolicy.ALWAYS,
				3,
				failOpen,
				Instant.now()
		);
	}

}
