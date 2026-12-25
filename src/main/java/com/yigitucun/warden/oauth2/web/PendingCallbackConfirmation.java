package com.yigitucun.warden.oauth2.web;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;
import java.util.UUID;

public record PendingCallbackConfirmation(
		String token,
		UUID realmId,
		String realmName,
		String clientId,
		String clientName,
		String applicationType,
		String redirectUri,
		String state,
		String originalQueryString,
		Instant expiresAt
) implements Serializable {

	@Serial
	private static final long serialVersionUID = 1L;

	public boolean isExpired(Instant now) {
		return this.expiresAt == null || !now.isBefore(this.expiresAt);
	}

}
