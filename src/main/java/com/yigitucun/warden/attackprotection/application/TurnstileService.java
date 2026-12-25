package com.yigitucun.warden.attackprotection.application;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.aot.hint.annotation.RegisterReflectionForBinding;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;

/**
 * Server-side verifier for Cloudflare Turnstile bot protection.
 *
 * <p>Never logs secret keys or raw Turnstile tokens.
 */
@Service
@RegisterReflectionForBinding(TurnstileService.TurnstileVerifyResponse.class)
public class TurnstileService {

	public static final String SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
	public static final String RESPONSE_PARAM = "cf-turnstile-response";
	private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(3);
	private static final Duration READ_TIMEOUT = Duration.ofSeconds(3);
	private static final Logger log = LoggerFactory.getLogger(TurnstileService.class);

	private final AttackProtectionSettingsService settingsService;
	private final AttackProtectionPolicyService policyService;
	private final SecurityEventRecorder securityEventRecorder;
	private final RestClient restClient;

	@Autowired
	public TurnstileService(
			AttackProtectionSettingsService settingsService,
			AttackProtectionPolicyService policyService,
			SecurityEventRecorder securityEventRecorder
	) {
		this(settingsService, policyService, securityEventRecorder, createDefaultRestClient());
	}

	TurnstileService(
			AttackProtectionSettingsService settingsService,
			AttackProtectionPolicyService policyService,
			SecurityEventRecorder securityEventRecorder,
			RestClient restClient
	) {
		this.settingsService = settingsService;
		this.policyService = policyService;
		this.securityEventRecorder = securityEventRecorder;
		this.restClient = restClient;
	}

	public boolean isRequired(UUID realmId, TurnstileFlow flow, String clientIp, String optionalUsername) {
		return this.policyService.isTurnstileRequired(realmId, flow, clientIp, optionalUsername);
	}

	public TurnstileVerificationResult verifyIfRequired(
			UUID realmId,
			TurnstileFlow flow,
			String token,
			String remoteIp,
			String optionalUsername
	) {
		return verifyIfRequired(realmId, flow, token, remoteIp, optionalUsername, "");
	}

	public TurnstileVerificationResult verifyIfRequired(
			UUID realmId,
			TurnstileFlow flow,
			String token,
			String remoteIp,
			String optionalUsername,
			String clientKey
	) {
		if (!this.policyService.isTurnstileRequired(realmId, flow, remoteIp, optionalUsername)) {
			return TurnstileVerificationResult.ALLOWED;
		}
		String safeClientKey = clientKey != null ? clientKey.trim() : "";
		if (token == null || token.isBlank()) {
			this.securityEventRecorder.recordEvent(realmId, SecurityEventType.BOT_CHECK_FAILURE, safeClientKey, flow.actionName());
			return TurnstileVerificationResult.rejected("missing_token");
		}

		RealmAttackProtection settings = this.settingsService.getOrDefaults(realmId);
		Optional<String> secretOpt = this.settingsService.decryptTurnstileSecret(settings);
		if (secretOpt.isEmpty()) {
			log.warn("Turnstile is enabled for realm {} but secret key could not be loaded (failOpen={})",
					realmId, settings.turnstileFailOpen());
			if (settings.turnstileFailOpen()) {
				return TurnstileVerificationResult.ALLOWED;
			}
			this.securityEventRecorder.recordEvent(realmId, SecurityEventType.BOT_CHECK_FAILURE, safeClientKey, flow.actionName());
			return TurnstileVerificationResult.rejected("configuration_error");
		}

		MultiValueMap<String, String> formData = new LinkedMultiValueMap<>();
		formData.add("secret", secretOpt.get());
		formData.add("response", token.trim());
		if (remoteIp != null && !remoteIp.isBlank()) {
			formData.add("remoteip", remoteIp.trim());
		}

		TurnstileVerifyResponse response;
		try {
			response = this.restClient.post()
					.uri(SITEVERIFY_URL)
					.contentType(MediaType.APPLICATION_FORM_URLENCODED)
					.body(formData)
					.retrieve()
					.body(TurnstileVerifyResponse.class);
		}
		catch (RuntimeException ex) {
			// Never log secret key or raw token.
			log.warn("Turnstile verification request failed for realm {} flow {} (failOpen={}): {}",
					realmId, flow.actionName(), settings.turnstileFailOpen(), ex.getClass().getSimpleName());
			if (settings.turnstileFailOpen()) {
				return TurnstileVerificationResult.ALLOWED;
			}
			this.securityEventRecorder.recordEvent(realmId, SecurityEventType.BOT_CHECK_FAILURE, safeClientKey, flow.actionName());
			return TurnstileVerificationResult.rejected("upstream_error");
		}

		if (response == null || !response.success()) {
			this.securityEventRecorder.recordEvent(realmId, SecurityEventType.BOT_CHECK_FAILURE, safeClientKey, flow.actionName());
			return TurnstileVerificationResult.rejected("verification_failed");
		}
		if (response.action() != null && !response.action().isBlank()
				&& !flow.actionName().equals(response.action())) {
			this.securityEventRecorder.recordEvent(realmId, SecurityEventType.BOT_CHECK_FAILURE, safeClientKey, flow.actionName());
			return TurnstileVerificationResult.rejected("action_mismatch");
		}

		return TurnstileVerificationResult.ALLOWED;
	}

	private static RestClient createDefaultRestClient() {
		SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
		factory.setConnectTimeout(CONNECT_TIMEOUT);
		factory.setReadTimeout(READ_TIMEOUT);
		return RestClient.builder()
				.requestFactory(factory)
				.build();
	}

	public record TurnstileVerificationResult(boolean allowed, String failureReason) {

		public static final TurnstileVerificationResult ALLOWED = new TurnstileVerificationResult(true, null);

		public static TurnstileVerificationResult rejected(String reason) {
			return new TurnstileVerificationResult(false, reason);
		}

	}

	public record TurnstileVerifyResponse(
			boolean success,
			@JsonProperty("challenge_ts") String challengeTs,
			String hostname,
			@JsonProperty("error-codes") List<String> errorCodes,
			String action,
			String cdata
	) {
	}

}
