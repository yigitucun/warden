package com.yigitucun.warden.attackprotection.application;

import java.time.Duration;
import java.util.Optional;

import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;

/**
 * Verifier for Cloudflare Turnstile ({@code https://challenges.cloudflare.com/turnstile/v0/siteverify}).
 */
@Component
public class TurnstileBotDetectionVerifier implements BotDetectionProviderVerifier {

	public static final String SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
	private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(3);
	private static final Duration READ_TIMEOUT = Duration.ofSeconds(3);
	private static final Logger log = LoggerFactory.getLogger(TurnstileBotDetectionVerifier.class);

	private final AttackProtectionSettingsService settingsService;
	private final RestClient restClient;

	@Autowired
	public TurnstileBotDetectionVerifier(AttackProtectionSettingsService settingsService) {
		this(settingsService, createDefaultRestClient());
	}

	TurnstileBotDetectionVerifier(AttackProtectionSettingsService settingsService, RestClient restClient) {
		this.settingsService = settingsService;
		this.restClient = restClient;
	}

	@Override
	public BotDetectionProvider provider() {
		return BotDetectionProvider.TURNSTILE;
	}

	@Override
	public TurnstileService.TurnstileVerificationResult verify(
			RealmAttackProtection settings,
			TurnstileFlow flow,
			String token,
			String remoteIp
	) {
		Optional<String> secretOpt = this.settingsService.decryptTurnstileSecret(settings);
		if (secretOpt.isEmpty()) {
			log.warn("Turnstile is enabled for realm {} but secret key could not be loaded (failOpen={})",
					settings.realmId(), settings.turnstileFailOpen());
			return settings.turnstileFailOpen()
					? TurnstileService.TurnstileVerificationResult.ALLOWED
					: TurnstileService.TurnstileVerificationResult.rejected("configuration_error");
		}

		MultiValueMap<String, String> formData = new LinkedMultiValueMap<>();
		formData.add("secret", secretOpt.get());
		formData.add("response", token.trim());
		if (remoteIp != null && !remoteIp.isBlank()) {
			formData.add("remoteip", remoteIp.trim());
		}

		TurnstileService.TurnstileVerifyResponse response;
		try {
			response = this.restClient.post()
					.uri(SITEVERIFY_URL)
					.contentType(MediaType.APPLICATION_FORM_URLENCODED)
					.body(formData)
					.retrieve()
					.body(TurnstileService.TurnstileVerifyResponse.class);
		}
		catch (RuntimeException ex) {
			log.warn("Turnstile verification request failed for realm {} flow {} (failOpen={}): {}",
					settings.realmId(), flow.actionName(), settings.turnstileFailOpen(), ex.getClass().getSimpleName());
			return settings.turnstileFailOpen()
					? TurnstileService.TurnstileVerificationResult.ALLOWED
					: TurnstileService.TurnstileVerificationResult.rejected("upstream_error");
		}

		if (response == null || !response.success()) {
			return TurnstileService.TurnstileVerificationResult.rejected("verification_failed");
		}
		if (response.action() != null && !response.action().isBlank()
				&& !flow.actionName().equals(response.action())) {
			return TurnstileService.TurnstileVerificationResult.rejected("action_mismatch");
		}
		return TurnstileService.TurnstileVerificationResult.ALLOWED;
	}

	@Override
	public BotProviderTestResult testConfiguration(RealmAttackProtection settings) {
		Optional<String> secretOpt = this.settingsService.decryptTurnstileSecret(settings);
		if (secretOpt.isEmpty()) {
			return new BotProviderTestResult(false, false, "admin.attackProtection.bot.test.missingSecret", 0);
		}
		MultiValueMap<String, String> formData = new LinkedMultiValueMap<>();
		formData.add("secret", secretOpt.get());
		formData.add("response", "warden-connectivity-probe");
		try {
			TurnstileService.TurnstileVerifyResponse response = this.restClient.post()
					.uri(SITEVERIFY_URL)
					.contentType(MediaType.APPLICATION_FORM_URLENCODED)
					.body(formData)
					.retrieve()
					.body(TurnstileService.TurnstileVerifyResponse.class);
			boolean invalidSecret = response != null && response.errorCodes() != null
					&& response.errorCodes().contains("invalid-input-secret");
			if (invalidSecret) {
				return new BotProviderTestResult(true, false, "admin.attackProtection.bot.test.invalidSecret", 200);
			}
			return new BotProviderTestResult(true, true, "admin.attackProtection.bot.test.ok", 200);
		}
		catch (RuntimeException ex) {
			log.warn("Turnstile connectivity probe failed for realm {}: {}",
					settings.realmId(), ex.getClass().getSimpleName());
			return new BotProviderTestResult(false, false, "admin.attackProtection.bot.test.unreachable", 0);
		}
	}

	private static RestClient createDefaultRestClient() {
		SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
		factory.setConnectTimeout(CONNECT_TIMEOUT);
		factory.setReadTimeout(READ_TIMEOUT);
		return RestClient.builder().requestFactory(factory).build();
	}

}
