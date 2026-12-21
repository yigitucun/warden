package com.yigitucun.warden.webhook.domain;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record RealmWebhook(
		UUID id,
		UUID realmId,
		String name,
		String targetUrl,
		String secretEncrypted,
		boolean enabled,
		List<String> eventTypes,
		Instant createdAt,
		Instant updatedAt
) {

	public boolean subscribesTo(String eventType) {
		if (eventType == null || eventTypes == null || eventTypes.isEmpty()) {
			return false;
		}
		return eventTypes.contains(WebhookEventCatalog.WILDCARD) || eventTypes.contains(eventType);
	}

}
