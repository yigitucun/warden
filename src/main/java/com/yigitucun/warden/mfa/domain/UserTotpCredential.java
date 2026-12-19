package com.yigitucun.warden.mfa.domain;

import java.time.Instant;
import java.util.UUID;

public record UserTotpCredential(
		UUID userId,
		UUID realmId,
		String encryptedSecret,
		boolean enabled,
		Long lastUsedTimeStep,
		Instant createdAt,
		Instant verifiedAt
) {

	@Override
	public String toString() {
		return "UserTotpCredential[userId=" + this.userId
				+ ", realmId=" + this.realmId
				+ ", encryptedSecret=[REDACTED]"
				+ ", enabled=" + this.enabled
				+ ", lastUsedTimeStep=" + this.lastUsedTimeStep
				+ ", createdAt=" + this.createdAt
				+ ", verifiedAt=" + this.verifiedAt
				+ "]";
	}

}
