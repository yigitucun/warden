package com.yigitucun.warden.jwk.application;

/**
 * Test-only bridge exposing legacy {@code v1:} ciphertext generation to integration tests
 * outside {@code com.yigitucun.warden.jwk.application} without exposing AAD-less encryption
 * in production APIs.
 */
public final class LegacyV1CiphertextHelper {

	private LegacyV1CiphertextHelper() {
	}

	public static String encryptLegacyV1(KeyEncryptionService service, String plaintext) {
		return service.encryptLegacyV1ForTest(plaintext);
	}

}
