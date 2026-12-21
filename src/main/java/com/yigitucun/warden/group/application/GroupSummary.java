package com.yigitucun.warden.group.application;

import java.time.Instant;
import java.util.UUID;

public record GroupSummary(
		UUID id,
		UUID realmId,
		String name,
		String description,
		long memberCount,
		long roleCount,
		Instant createdAt,
		Instant updatedAt
) {
}
