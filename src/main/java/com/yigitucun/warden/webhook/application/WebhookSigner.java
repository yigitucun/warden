package com.yigitucun.warden.webhook.application;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.HexFormat;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class WebhookSigner {

	public static final String SECRET_PREFIX = "whsec_";
	public static final String HEADER_EVENT = "X-Warden-Event";
	public static final String HEADER_DELIVERY = "X-Warden-Delivery";
	public static final String HEADER_SIGNATURE = "X-Warden-Signature";

	private static final String HMAC_ALGORITHM = "HmacSHA256";
	private static final int SECRET_RANDOM_BYTES = 32;
	private static final HexFormat HEX = HexFormat.of();
	private static final SecureRandom SECURE_RANDOM = new SecureRandom();

	private WebhookSigner() {
	}

	public static String generateSecret() {
		byte[] randomBytes = new byte[SECRET_RANDOM_BYTES];
		SECURE_RANDOM.nextBytes(randomBytes);
		return SECRET_PREFIX + HEX.formatHex(randomBytes);
	}

	public static String computeSignatureHeader(String secret, long timestampEpochSeconds, String rawBody) {
		String hmacHex = computeHmacSha256Hex(secret, timestampEpochSeconds, rawBody);
		return "t=" + timestampEpochSeconds + ",v1=" + hmacHex;
	}

	public static String computeHmacSha256Hex(String secret, long timestampEpochSeconds, String rawBody) {
		if (secret == null || secret.isEmpty()) {
			throw new IllegalArgumentException("Webhook signing secret must not be empty");
		}
		if (rawBody == null) {
			throw new IllegalArgumentException("Webhook payload body must not be null");
		}
		try {
			Mac mac = Mac.getInstance(HMAC_ALGORITHM);
			SecretKeySpec keySpec = new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), HMAC_ALGORITHM);
			mac.init(keySpec);
			String signedPayload = timestampEpochSeconds + "." + rawBody;
			byte[] digest = mac.doFinal(signedPayload.getBytes(StandardCharsets.UTF_8));
			return HEX.formatHex(digest);
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("Failed to compute webhook HMAC-SHA256 signature", ex);
		}
	}

}
