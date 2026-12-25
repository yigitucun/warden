package com.yigitucun.warden.attackprotection.application;

import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;

/**
 * Strategy interface for verifying bot detection challenges across supported providers.
 *
 * <p>Implementations must never log secrets, API keys, or raw challenge tokens.
 */
public interface BotDetectionProviderVerifier {

	BotDetectionProvider provider();

	TurnstileService.TurnstileVerificationResult verify(
			RealmAttackProtection settings,
			TurnstileFlow flow,
			String token,
			String remoteIp
	);

	BotProviderTestResult testConfiguration(RealmAttackProtection settings);

	record BotProviderTestResult(
			boolean reachable,
			boolean validCredentials,
			String messageKey,
			int statusCode
	) {
	}

}
