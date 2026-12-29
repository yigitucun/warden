package com.yigitucun.warden.oauth2.domain;

import java.time.Instant;
import java.util.UUID;

import org.jspecify.annotations.Nullable;

public record BackChannelLogoutDelivery(
		UUID id,
		UUID realmId,
		UUID registeredClientId,
		String clientId,
		@Nullable UUID userId,
		@Nullable String oidcSid,
		String issuer,
		String targetUri,
		String logoutTokenJti,
		String subject,
		BackChannelLogoutDeliveryStatus status,
		int attemptCount,
		int maxAttempts,
		Instant nextAttemptAt,
		@Nullable Integer lastHttpStatus,
		@Nullable String lastError,
		Instant createdAt,
		@Nullable Instant deliveredAt
) {
}
