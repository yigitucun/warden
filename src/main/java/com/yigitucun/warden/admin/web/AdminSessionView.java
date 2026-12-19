package com.yigitucun.warden.admin.web;

import java.time.Instant;
import java.util.UUID;

public record AdminSessionView(
		UUID id,
		UUID userId,
		String username,
		String ipAddress,
		String userAgent,
		Instant createdAt,
		Instant lastAccessedAt
) {

}
