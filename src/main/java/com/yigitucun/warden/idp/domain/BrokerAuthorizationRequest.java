package com.yigitucun.warden.idp.domain;

import java.io.Serial;
import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

import org.jspecify.annotations.Nullable;

public record BrokerAuthorizationRequest(
		UUID realmId,
		UUID providerId,
		String alias,
		String state,
		String nonce,
		String codeVerifier,
		String redirectUri,
		Instant createdAt,
		String oauth2ClientId,
		Intent intent,
		@Nullable UUID linkingUserId
) implements Serializable {

	@Serial
	private static final long serialVersionUID = 2L;

	public static final String SESSION_ATTRIBUTE = "WARDEN_BROKER_AUTH_REQUEST";
	public static final Duration MAX_AGE = Duration.ofMinutes(10);

	public enum Intent implements Serializable {
		LOGIN,
		LINK
	}

	public BrokerAuthorizationRequest {
		if (intent == null) {
			intent = Intent.LOGIN;
		}
	}

	public BrokerAuthorizationRequest(
			UUID realmId,
			UUID providerId,
			String alias,
			String state,
			String nonce,
			String codeVerifier,
			String redirectUri,
			Instant createdAt,
			String oauth2ClientId
	) {
		this(realmId, providerId, alias, state, nonce, codeVerifier, redirectUri, createdAt, oauth2ClientId, Intent.LOGIN, null);
	}

	public BrokerAuthorizationRequest(
			UUID realmId,
			UUID providerId,
			String alias,
			String state,
			String nonce,
			String codeVerifier,
			String redirectUri,
			Instant createdAt
	) {
		this(realmId, providerId, alias, state, nonce, codeVerifier, redirectUri, createdAt, null, Intent.LOGIN, null);
	}

	public BrokerAuthorizationRequest(
			UUID realmId,
			UUID providerId,
			String alias,
			String state,
			String nonce,
			String redirectUri,
			Instant createdAt
	) {
		this(realmId, providerId, alias, state, nonce, null, redirectUri, createdAt, null, Intent.LOGIN, null);
	}

	public static BrokerAuthorizationRequest forLink(
			UUID realmId,
			UUID providerId,
			String alias,
			String state,
			String nonce,
			String codeVerifier,
			String redirectUri,
			Instant createdAt,
			UUID linkingUserId
	) {
		if (linkingUserId == null) {
			throw new IllegalArgumentException("Linking user ID is required for LINK intent");
		}
		return new BrokerAuthorizationRequest(
				realmId,
				providerId,
				alias,
				state,
				nonce,
				codeVerifier,
				redirectUri,
				createdAt,
				null,
				Intent.LINK,
				linkingUserId
		);
	}

	public static String computeS256CodeChallenge(String codeVerifier) {
		try {
			byte[] digest = MessageDigest.getInstance("SHA-256")
					.digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
			return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-256 algorithm not available", ex);
		}
	}

	public boolean isLink() {
		return this.intent == Intent.LINK;
	}

	public boolean isExpired(Instant now) {
		return this.createdAt == null || now.isAfter(this.createdAt.plus(MAX_AGE));
	}

	@Override
	public String toString() {
		return "BrokerAuthorizationRequest["
				+ "realmId=" + this.realmId
				+ ", providerId=" + this.providerId
				+ ", alias=" + this.alias
				+ ", intent=" + this.intent
				+ ", linkingUserId=" + this.linkingUserId
				+ ", state=[REDACTED]"
				+ ", nonce=[REDACTED]"
				+ ", codeVerifier=[REDACTED]"
				+ ", redirectUri=" + this.redirectUri
				+ ", oauth2ClientId=" + this.oauth2ClientId
				+ ", createdAt=" + this.createdAt
				+ ']';
	}

}
