package com.yigitucun.warden.idp.domain;

import java.io.Serial;
import java.io.Serializable;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

public record BrokerAuthorizationRequest(
		UUID realmId,
		UUID providerId,
		String alias,
		String state,
		String nonce,
		String codeVerifier,
		String redirectUri,
		Instant createdAt,
		String oauth2ClientId
) implements Serializable {

	@Serial
	private static final long serialVersionUID = 1L;

	public static final String SESSION_ATTRIBUTE = "WARDEN_BROKER_AUTH_REQUEST";
	public static final Duration MAX_AGE = Duration.ofMinutes(10);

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
		this(realmId, providerId, alias, state, nonce, codeVerifier, redirectUri, createdAt, null);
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
		this(realmId, providerId, alias, state, nonce, null, redirectUri, createdAt, null);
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
				+ ", state=[REDACTED]"
				+ ", nonce=[REDACTED]"
				+ ", codeVerifier=[REDACTED]"
				+ ", redirectUri=" + this.redirectUri
				+ ", oauth2ClientId=" + this.oauth2ClientId
				+ ", createdAt=" + this.createdAt
				+ ']';
	}

}
