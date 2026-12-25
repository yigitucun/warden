package com.yigitucun.warden.attackprotection.application;

import java.net.SocketTimeoutException;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.attackprotection.domain.TurnstilePolicy;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withException;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class RecaptchaV2BotDetectionVerifierTest {

	private static final UUID REALM_ID = UUID.fromString("00000000-0000-0000-0000-0000000000cc");
	private static final String SECRET = "super-secret-recaptcha-key";

	@Test
	void verifiesValidAndInvalidTokensAndRespectsFailOpen() {
		AttackProtectionSettingsService settingsService = mock(AttackProtectionSettingsService.class);
		when(settingsService.decryptTurnstileSecret(any())).thenReturn(Optional.of(SECRET));

		RestClient.Builder builder = RestClient.builder();
		MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
		RecaptchaV2BotDetectionVerifier verifier = new RecaptchaV2BotDetectionVerifier(settingsService, builder.build());

		RealmAttackProtection failOpenSettings = settings(true);
		RealmAttackProtection failClosedSettings = settings(false);

		server.expect(requestTo(RecaptchaV2BotDetectionVerifier.SITEVERIFY_URL))
				.andExpect(method(org.springframework.http.HttpMethod.POST))
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_FORM_URLENCODED))
				.andRespond(withSuccess("{\"success\":true}", MediaType.APPLICATION_JSON));
		assertThat(verifier.verify(failClosedSettings, TurnstileFlow.LOGIN, "tok-ok", "203.0.113.5").allowed()).isTrue();
		server.verify();
		server.reset();

		server.expect(requestTo(RecaptchaV2BotDetectionVerifier.SITEVERIFY_URL))
				.andRespond(withSuccess("{\"success\":false,\"error-codes\":[\"invalid-input-response\"]}", MediaType.APPLICATION_JSON));
		assertThat(verifier.verify(failClosedSettings, TurnstileFlow.LOGIN, "tok-bad", "203.0.113.5").failureReason())
				.isEqualTo("verification_failed");
		server.verify();
		server.reset();

		server.expect(requestTo(RecaptchaV2BotDetectionVerifier.SITEVERIFY_URL))
				.andRespond(withException(new SocketTimeoutException("timed out")));
		assertThat(verifier.verify(failOpenSettings, TurnstileFlow.LOGIN, "tok-timeout", "203.0.113.5").allowed()).isTrue();
		server.verify();
		server.reset();

		server.expect(requestTo(RecaptchaV2BotDetectionVerifier.SITEVERIFY_URL))
				.andRespond(withException(new SocketTimeoutException("timed out")));
		assertThat(verifier.verify(failClosedSettings, TurnstileFlow.LOGIN, "tok-timeout", "203.0.113.5").failureReason())
				.isEqualTo("upstream_error");
		server.verify();
		server.reset();

		server.expect(requestTo(RecaptchaV2BotDetectionVerifier.SITEVERIFY_URL))
				.andRespond(withSuccess("{\"success\":false,\"error-codes\":[\"invalid-input-secret\"]}", MediaType.APPLICATION_JSON));
		BotDetectionProviderVerifier.BotProviderTestResult probe = verifier.testConfiguration(failClosedSettings);
		assertThat(probe.reachable()).isTrue();
		assertThat(probe.validCredentials()).isFalse();

		server.verify();
	}

	private static RealmAttackProtection settings(boolean failOpen) {
		return RealmAttackProtection.defaults(REALM_ID).withBotDetection(
				true,
				BotDetectionProvider.RECAPTCHA_V2,
				"site-key",
				"v1:encrypted",
				"",
				TurnstilePolicy.ALWAYS,
				TurnstilePolicy.NEVER,
				TurnstilePolicy.NEVER,
				3,
				failOpen,
				50_000,
				300,
				Instant.now()
		);
	}

}
