package com.yigitucun.warden.passwordless.domain;

import java.time.Instant;
import java.util.UUID;

public record PasswordlessChallenge(
		UUID id,
		UUID realmId,
		UUID userId,
		PasswordlessChallengePurpose purpose,
		String secretHash,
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

	@Override
	public String toString() {
		return "PasswordlessChallenge[id=" + this.id
				+ ", realmId=" + this.realmId
				+ ", userId=" + this.userId
				+ ", purpose=" + this.purpose
				+ ", secretHash=[REDACTED]"
				+ ", attemptCount=" + this.attemptCount
				+ ", maxAttempts=" + this.maxAttempts
				+ ", expiresAt=" + this.expiresAt
				+ ", consumedAt=" + this.consumedAt
				+ ", lastSentAt=" + this.lastSentAt
				+ ", createdAt=" + this.createdAt
				+ "]";
	}

}
