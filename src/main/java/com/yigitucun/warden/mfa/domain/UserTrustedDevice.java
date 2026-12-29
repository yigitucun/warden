package com.yigitucun.warden.mfa.domain;

import java.time.Instant;
import java.util.UUID;

public record UserTrustedDevice(
		UUID id,
		UUID realmId,
		UUID userId,
		String tokenHash,
		String deviceLabel,
		String userAgent,
		String ipAddress,
		Instant createdAt,
		Instant lastUsedAt,
		Instant expiresAt,
		Instant revokedAt
) {

	public boolean isActive(Instant now) {
		return this.revokedAt == null && this.expiresAt != null && this.expiresAt.isAfter(now);
	}

	@Override
	public String toString() {
		return "UserTrustedDevice[id=" + this.id
				+ ", realmId=" + this.realmId
				+ ", userId=" + this.userId
				+ ", tokenHash=[REDACTED]"
				+ ", deviceLabel=" + this.deviceLabel
				+ ", ipAddress=" + this.ipAddress
				+ ", createdAt=" + this.createdAt
				+ ", lastUsedAt=" + this.lastUsedAt
				+ ", expiresAt=" + this.expiresAt
				+ ", revokedAt=" + this.revokedAt
				+ "]";
	}

}
