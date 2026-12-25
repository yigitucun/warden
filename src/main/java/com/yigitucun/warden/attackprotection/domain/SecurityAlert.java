package com.yigitucun.warden.attackprotection.domain;

import java.time.Instant;
import java.util.UUID;

public record SecurityAlert(
		UUID id,
		UUID realmId,
		String alertType,
		SecurityAlertSeverity severity,
		SecurityAlertStatus status,
		String title,
		String summary,
		String subjectUsername,
		String sourceIp,
		String clientKey,
		String metadataJson,
		long occurrenceCount,
		Instant firstSeenAt,
		Instant lastSeenAt,
		String acknowledgedBy,
		Instant acknowledgedAt,
		String resolvedBy,
		Instant resolvedAt
) {
}
