package com.yigitucun.warden.mfa.domain;

import java.time.Instant;
import java.util.UUID;

public record EmailMfaChallenge(
		UUID id,
		UUID realmId,
		UUID userId,
		String codeHash,
		String salt,
		int attemptCount,
		int maxAttempts,
		Instant expiresAt,
		Instant consumedAt,
		Instant lastSentAt,
		Instant createdAt
) {

	public boolean isConsumed() {
		return this.consumedAt != null;
	}

	public boolean isExpired(Instant now) {
		return this.expiresAt == null || !this.expiresAt.isAfter(now);
	}

	public boolean isExhausted() {
		return this.attemptCount >= this.maxAttempts;
	}

	public boolean isUsable(Instant now) {
		return !isConsumed() && !isExpired(now) && !isExhausted();
	}

}
