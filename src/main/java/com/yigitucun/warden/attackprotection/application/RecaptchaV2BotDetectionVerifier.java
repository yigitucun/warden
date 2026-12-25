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
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Verifier for Google reCAPTCHA v2 ({@code https://www.google.com/recaptcha/api/siteverify}).
 * Uses reflection-free Jackson tree parsing for GraalVM Native Image readiness.
 */
@Component
public class RecaptchaV2BotDetectionVerifier implements BotDetectionProviderVerifier {

	public static final String SITEVERIFY_URL = "https://www.google.com/recaptcha/api/siteverify";
	private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(3);
	private static final Duration READ_TIMEOUT = Duration.ofSeconds(3);
	private static final Logger log = LoggerFactory.getLogger(RecaptchaV2BotDetectionVerifier.class);

	private final AttackProtectionSettingsService settingsService;
	private final RestClient restClient;
	private final JsonMapper jsonMapper = JsonMapper.builder().build();

	@Autowired
	public RecaptchaV2BotDetectionVerifier(AttackProtectionSettingsService settingsService) {
		this(settingsService, createDefaultRestClient());
	}

	RecaptchaV2BotDetectionVerifier(AttackProtectionSettingsService settingsService, RestClient restClient) {
		this.settingsService = settingsService;
		this.restClient = restClient;
	}

	@Override
	public BotDetectionProvider provider() {
		return BotDetectionProvider.RECAPTCHA_V2;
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
			log.warn("reCAPTCHA v2 is enabled for realm {} but secret key could not be loaded (failOpen={})",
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

		String body;
		try {
			body = this.restClient.post()
					.uri(SITEVERIFY_URL)
					.contentType(MediaType.APPLICATION_FORM_URLENCODED)
					.body(formData)
					.retrieve()
					.body(String.class);
		}
		catch (RuntimeException ex) {
			log.warn("reCAPTCHA v2 verification request failed for realm {} flow {} (failOpen={}): {}",
					settings.realmId(), flow.actionName(), settings.turnstileFailOpen(), ex.getClass().getSimpleName());
			return settings.turnstileFailOpen()
					? TurnstileService.TurnstileVerificationResult.ALLOWED
					: TurnstileService.TurnstileVerificationResult.rejected("upstream_error");
		}

		try {
			JsonNode root = body != null ? this.jsonMapper.readTree(body) : null;
			boolean success = root != null && root.path("success").asBoolean(false);
			return success
					? TurnstileService.TurnstileVerificationResult.ALLOWED
					: TurnstileService.TurnstileVerificationResult.rejected("verification_failed");
		}
		catch (RuntimeException ex) {
			log.warn("reCAPTCHA v2 response parse failed for realm {} (failOpen={}): {}",
					settings.realmId(), settings.turnstileFailOpen(), ex.getClass().getSimpleName());
			return settings.turnstileFailOpen()
					? TurnstileService.TurnstileVerificationResult.ALLOWED
					: TurnstileService.TurnstileVerificationResult.rejected("upstream_error");
		}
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
			String body = this.restClient.post()
					.uri(SITEVERIFY_URL)
					.contentType(MediaType.APPLICATION_FORM_URLENCODED)
					.body(formData)
					.retrieve()
					.body(String.class);
			JsonNode root = body != null ? this.jsonMapper.readTree(body) : null;
			boolean invalidSecret = containsErrorCode(root, "invalid-input-secret");
			if (invalidSecret) {
				return new BotProviderTestResult(true, false, "admin.attackProtection.bot.test.invalidSecret", 200);
			}
			return new BotProviderTestResult(true, true, "admin.attackProtection.bot.test.ok", 200);
		}
		catch (RuntimeException ex) {
			log.warn("reCAPTCHA v2 connectivity probe failed for realm {}: {}",
					settings.realmId(), ex.getClass().getSimpleName());
			return new BotProviderTestResult(false, false, "admin.attackProtection.bot.test.unreachable", 0);
		}
	}

	private static boolean containsErrorCode(JsonNode root, String code) {
		if (root == null) {
			return false;
		}
		JsonNode errors = root.get("error-codes");
		if (errors == null || !errors.isArray()) {
			return false;
		}
		for (JsonNode entry : errors) {
			if (code.equals(entry.asString())) {
				return true;
			}
		}
		return false;
	}

	private static RestClient createDefaultRestClient() {
		SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
		factory.setConnectTimeout(CONNECT_TIMEOUT);
		factory.setReadTimeout(READ_TIMEOUT);
		return RestClient.builder().requestFactory(factory).build();
	}

}
