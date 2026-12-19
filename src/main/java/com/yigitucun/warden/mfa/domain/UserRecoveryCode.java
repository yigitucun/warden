package com.yigitucun.warden.mfa.domain;

import java.time.Instant;
import java.util.UUID;

public record UserRecoveryCode(
		UUID id,
		UUID realmId,
		UUID userId,
		String codeHash,
		Instant usedAt,
		Instant createdAt
) {

	public boolean isUsed() {
		return this.usedAt != null;
	}

	@Override
	public String toString() {
		return "UserRecoveryCode[id=" + this.id
				+ ", realmId=" + this.realmId
				+ ", userId=" + this.userId
				+ ", codeHash=[REDACTED]"
				+ ", usedAt=" + this.usedAt
				+ ", createdAt=" + this.createdAt
				+ "]";
	}

}
