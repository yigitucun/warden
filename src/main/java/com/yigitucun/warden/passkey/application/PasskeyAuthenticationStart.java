package com.yigitucun.warden.passkey.application;

import java.util.List;

import com.yigitucun.warden.passkey.domain.PendingPasskeyChallenge;

public record PasskeyAuthenticationStart(
		PendingPasskeyChallenge pendingChallenge,
		String optionsJson,
		String rpId,
		String challengeBase64Url,
		List<String> allowCredentialIds,
		String userVerification
) {

	public PasskeyAuthenticationStart {
		allowCredentialIds = allowCredentialIds == null ? List.of() : List.copyOf(allowCredentialIds);
	}

}
