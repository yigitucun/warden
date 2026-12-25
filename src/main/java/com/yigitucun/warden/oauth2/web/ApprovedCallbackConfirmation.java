package com.yigitucun.warden.oauth2.web;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;
import java.util.UUID;

public record ApprovedCallbackConfirmation(
		UUID realmId,
		String clientId,
		String redirectUri,
		String originalQueryString,
		Instant expiresAt
) implements Serializable {

	@Serial
	private static final long serialVersionUID = 1L;

	public boolean matches(UUID realmId, String clientId, String redirectUri, String queryString, Instant now) {
		if (this.expiresAt == null || !now.isBefore(this.expiresAt)) {
			return false;
		}
		return this.realmId.equals(realmId)
				&& this.clientId.equals(clientId)
				&& this.redirectUri.equals(redirectUri)
				&& java.util.Objects.equals(this.originalQueryString, queryString);
	}

}
