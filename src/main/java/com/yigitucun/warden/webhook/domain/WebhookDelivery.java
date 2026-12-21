package com.yigitucun.warden.webhook.domain;

import java.time.Instant;
import java.util.UUID;

public record WebhookDelivery(
		UUID id,
		UUID webhookId,
		UUID realmId,
		UUID eventId,
		String eventType,
		String payload,
		WebhookDeliveryStatus status,
		int attemptCount,
		Instant nextAttemptAt,
		Integer lastHttpStatus,
		String lastError,
		Instant deliveredAt,
		Instant createdAt
) {

	public boolean isRetryable() {
		return status == WebhookDeliveryStatus.FAILED || status == WebhookDeliveryStatus.DEAD;
	}

}
