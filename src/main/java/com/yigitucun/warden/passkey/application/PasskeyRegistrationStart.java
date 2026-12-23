package com.yigitucun.warden.passkey.application;

import java.util.List;

import com.yigitucun.warden.passkey.domain.PendingPasskeyChallenge;

public record PasskeyRegistrationStart(
		PendingPasskeyChallenge pendingChallenge,
		String optionsJson,
		String rpId,
		String rpName,
		String challengeBase64Url,
		String userHandleBase64Url,
		List<String> excludeCredentialIds,
		String userVerification,
		String attestation
) {

	public PasskeyRegistrationStart {
		excludeCredentialIds = excludeCredentialIds == null ? List.of() : List.copyOf(excludeCredentialIds);
	}

}
