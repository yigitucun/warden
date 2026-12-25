package com.yigitucun.warden.attackprotection.application;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.aot.hint.annotation.RegisterReflectionForBinding;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

/**
 * Orchestrates bot detection verification across Cloudflare Turnstile, self-hosted ALTCHA,
 * Google reCAPTCHA v2, and hCaptcha.
 *
 * <p>Never logs secret keys or raw challenge tokens.
 */
@Service
@RegisterReflectionForBinding(TurnstileService.TurnstileVerifyResponse.class)
public class TurnstileService {

	public static final String SITEVERIFY_URL = TurnstileBotDetectionVerifier.SITEVERIFY_URL;
	public static final String RESPONSE_PARAM = "cf-turnstile-response";

	private final AttackProtectionSettingsService settingsService;
	private final AttackProtectionPolicyService policyService;
	private final SecurityEventRecorder securityEventRecorder;
	private final Map<BotDetectionProvider, BotDetectionProviderVerifier> verifiers;

	@Autowired
	public TurnstileService(
			AttackProtectionSettingsService settingsService,
			AttackProtectionPolicyService policyService,
			SecurityEventRecorder securityEventRecorder,
			List<BotDetectionProviderVerifier> verifierList
	) {
		this.settingsService = settingsService;
		this.policyService = policyService;
		this.securityEventRecorder = securityEventRecorder;
		EnumMap<BotDetectionProvider, BotDetectionProviderVerifier> map = new EnumMap<>(BotDetectionProvider.class);
		for (BotDetectionProviderVerifier verifier : verifierList) {
			map.put(verifier.provider(), verifier);
		}
		this.verifiers = Map.copyOf(map);
	}

	/**
	 * Package-private constructor preserved for existing Turnstile unit tests using MockRestServiceServer.
	 */
	TurnstileService(
			AttackProtectionSettingsService settingsService,
			AttackProtectionPolicyService policyService,
			SecurityEventRecorder securityEventRecorder,
			RestClient restClient
	) {
		this(
				settingsService,
				policyService,
				securityEventRecorder,
				List.of(new TurnstileBotDetectionVerifier(settingsService, restClient))
		);
	}

	public boolean isRequired(UUID realmId, TurnstileFlow flow, String clientIp, String optionalUsername) {
		return this.policyService.isTurnstileRequired(realmId, flow, clientIp, optionalUsername);
	}

	public String extractToken(HttpServletRequest request, UUID realmId) {
		RealmAttackProtection settings = this.settingsService.getOrDefaults(realmId);
		return extractToken(request, settings.botProvider());
	}

	public static String extractToken(HttpServletRequest request, BotDetectionProvider provider) {
		if (request == null) {
			return null;
		}
		BotDetectionProvider effective = provider != null ? provider : BotDetectionProvider.TURNSTILE;
		return request.getParameter(effective.responseParamName());
	}

	public BotDetectionProviderVerifier.BotProviderTestResult testProvider(UUID realmId) {
		RealmAttackProtection settings = this.settingsService.getOrDefaults(realmId);
		BotDetectionProviderVerifier verifier = this.verifiers.get(settings.botProvider());
		if (verifier == null) {
			return new BotDetectionProviderVerifier.BotProviderTestResult(
					false, false, "admin.attackProtection.bot.test.failed", 0);
		}
		return verifier.testConfiguration(settings);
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
		BotDetectionProviderVerifier verifier = this.verifiers.get(settings.botProvider());
		if (verifier == null) {
			if (settings.turnstileFailOpen() && settings.botProvider().requiresRemoteKeys()) {
				return TurnstileVerificationResult.ALLOWED;
			}
			this.securityEventRecorder.recordEvent(realmId, SecurityEventType.BOT_CHECK_FAILURE, safeClientKey, flow.actionName());
			return TurnstileVerificationResult.rejected("configuration_error");
		}

		TurnstileVerificationResult result = verifier.verify(settings, flow, token, remoteIp);
		if (!result.allowed()) {
			this.securityEventRecorder.recordEvent(realmId, SecurityEventType.BOT_CHECK_FAILURE, safeClientKey, flow.actionName());
		}
		return result;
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
