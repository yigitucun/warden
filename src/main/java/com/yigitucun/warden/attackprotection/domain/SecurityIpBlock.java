package com.yigitucun.warden.attackprotection.domain;

import java.time.Instant;
import java.util.UUID;

public record SecurityIpBlock(
		UUID id,
		UUID realmId,
		String ipAddress,
		String reason,
		String alertType,
		IpBlockSource source,
		Instant expiresAt,
		String createdBy,
		Instant createdAt
) {

	public boolean isActive(Instant now) {
		return this.expiresAt == null || this.expiresAt.isAfter(now);
	}

}
