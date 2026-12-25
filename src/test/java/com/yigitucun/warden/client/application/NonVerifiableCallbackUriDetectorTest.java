package com.yigitucun.warden.client.application;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class NonVerifiableCallbackUriDetectorTest {

	@ParameterizedTest
	@ValueSource(strings = {
			"http://localhost:3000/callback",
			"https://localhost/callback",
			"http://127.0.0.1:8080/cb",
			"http://127.1.2.3/cb",
			"http://[::1]:5173/callback",
			"https://devbox.local/callback",
			"myapp://oauth/callback",
			"com.example.mobile:/oauth2redirect"
	})
	void detectsNonVerifiableCallbacks(String uri) {
		assertThat(NonVerifiableCallbackUriDetector.isNonVerifiable(uri)).isTrue();
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"https://app.example.com/callback",
			"https://auth.acme.io:8443/oauth2/cb",
			"https://sub.localhost.example.com/cb"
	})
	void treatsStandardPublicHttpsCallbacksAsVerifiable(String uri) {
		assertThat(NonVerifiableCallbackUriDetector.isNonVerifiable(uri)).isFalse();
	}

}
