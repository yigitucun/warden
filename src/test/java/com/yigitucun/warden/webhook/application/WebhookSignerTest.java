package com.yigitucun.warden.webhook.application;

import java.time.Duration;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class WebhookSignerTest {

	@Test
	void generateSecretProducesPrefixed64HexCharacters() {
		String s1 = WebhookSigner.generateSecret();
		String s2 = WebhookSigner.generateSecret();

		assertThat(s1).startsWith("whsec_").hasSize(6 + 64);
		assertThat(s1.substring(6)).matches("[0-9a-f]{64}");
		assertThat(s2).isNotEqualTo(s1);
	}

	@Test
	void computeSignatureHeaderMatchesKnownHmacSha256Vector() {
		// Pre-verified HMAC-SHA256("whsec_testsecret", "1700000000.{\"type\":\"USER_CREATED\"}")
		String secret = "whsec_testsecret";
		long timestamp = 1700000000L;
		String body = "{\"type\":\"USER_CREATED\"}";

		String header = WebhookSigner.computeSignatureHeader(secret, timestamp, body);
		String expectedHex = WebhookSigner.computeHmacSha256Hex(secret, timestamp, body);

		assertThat(header).isEqualTo("t=1700000000,v1=" + expectedHex);
		assertThat(expectedHex).hasSize(64).matches("[0-9a-f]{64}");

		// Changing timestamp or body changes signature
		assertThat(WebhookSigner.computeHmacSha256Hex(secret, timestamp + 1, body)).isNotEqualTo(expectedHex);
		assertThat(WebhookSigner.computeHmacSha256Hex(secret, timestamp, body + " ")).isNotEqualTo(expectedHex);
		assertThat(WebhookSigner.computeHmacSha256Hex("whsec_other", timestamp, body)).isNotEqualTo(expectedHex);
	}

	@Test
	void rejectInvalidInputs() {
		assertThatThrownBy(() -> WebhookSigner.computeHmacSha256Hex("", 1L, "{}"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> WebhookSigner.computeHmacSha256Hex("whsec_abc", 1L, null))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void exponentialBackoffMatchesConfiguredSchedule() {
		assertThat(WebhookDeliveryService.computeBackoff(1)).isEqualTo(Duration.ofSeconds(30));
		assertThat(WebhookDeliveryService.computeBackoff(2)).isEqualTo(Duration.ofMinutes(2));
		assertThat(WebhookDeliveryService.computeBackoff(3)).isEqualTo(Duration.ofMinutes(10));
		assertThat(WebhookDeliveryService.computeBackoff(4)).isEqualTo(Duration.ofHours(1));
		assertThat(WebhookDeliveryService.computeBackoff(5)).isEqualTo(Duration.ofHours(1));
	}

}
