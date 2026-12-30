package com.yigitucun.warden.account.web;

import java.time.Instant;
import java.util.UUID;

public record AccountLinkedIdentityView(
		UUID id,
		UUID providerId,
		String providerDisplayName,
		String providerAlias,
		String providerIconName,
		boolean providerEnabled,
		String externalEmail,
		String externalUsername,
		Instant createdAt,
		Instant lastUsedAt,
		boolean canUnlink
) {
}
