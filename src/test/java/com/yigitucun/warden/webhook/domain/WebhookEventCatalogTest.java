package com.yigitucun.warden.webhook.domain;

import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;

import com.yigitucun.warden.audit.domain.AuditAction;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class WebhookEventCatalogTest {

	@Test
	void deviceAuthorizationEventsAreAllowedAndDeadLegacyNamesAreRemoved() {
		assertThat(WebhookEventCatalog.isOutboundAllowed("DEVICE_AUTHORIZATION_APPROVED")).isTrue();
		assertThat(WebhookEventCatalog.isOutboundAllowed("DEVICE_AUTHORIZATION_DENIED")).isTrue();
		assertThat(WebhookEventCatalog.isOutboundAllowed("OAUTH2_DEVICE_AUTHORIZED")).isFalse();
		assertThat(WebhookEventCatalog.isOutboundAllowed("OAUTH2_DEVICE_DENIED")).isFalse();
		assertThat(WebhookEventCatalog.isValidSubscription(WebhookEventCatalog.WILDCARD)).isTrue();
	}

	@Test
	void everyAllowedEventTypeMatchesALiveAuditAction() {
		Set<String> auditActionNames = Arrays.stream(AuditAction.values())
				.map(Enum::name)
				.collect(Collectors.toSet());

		assertThat(auditActionNames)
				.contains(
						AuditAction.DEVICE_AUTHORIZATION_APPROVED.name(),
						AuditAction.DEVICE_AUTHORIZATION_DENIED.name()
				)
				.doesNotContain("OAUTH2_DEVICE_AUTHORIZED", "OAUTH2_DEVICE_DENIED");

		assertThat(WebhookEventCatalog.allowedEventTypes())
				.isNotEmpty()
				.allMatch(eventType -> auditActionNames.contains(eventType)
						|| WebhookEventCatalog.PING_EVENT_TYPE.equals(eventType));
	}

}
