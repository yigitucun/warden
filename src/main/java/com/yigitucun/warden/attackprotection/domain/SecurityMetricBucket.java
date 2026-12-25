package com.yigitucun.warden.attackprotection.domain;

import java.time.Instant;
import java.util.UUID;

public record SecurityMetricBucket(
		UUID realmId,
		Instant bucketHour,
		SecurityEventType eventType,
		String clientKey,
		String connectionKey,
		long eventCount
) {
}
