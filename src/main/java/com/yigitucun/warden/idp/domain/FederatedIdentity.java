package com.yigitucun.warden.idp.domain;

import java.time.Instant;
import java.util.UUID;

public record FederatedIdentity(
		UUID id,
		UUID realmId,
		UUID userId,
		UUID providerId,
		String externalUserId,
		String externalEmail,
		String externalUsername,
		Instant createdAt,
		Instant lastUsedAt
) {

	public FederatedIdentity(
			UUID id,
			UUID realmId,
			UUID userId,
			UUID providerId,
			String externalUserId,
			String externalEmail,
			Instant createdAt
	) {
		this(id, realmId, userId, providerId, externalUserId, externalEmail, null, createdAt, createdAt);
	}

}
