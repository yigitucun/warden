package com.yigitucun.warden.webhook.domain;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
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

	@Test
	void expandedCatalogCoversExpectedCategoriesAndExactCount() {
		List<WebhookEventCatalog.EventCategory> categories = WebhookEventCatalog.categorizedEventTypes();
		assertThat(categories).hasSize(7);

		List<String> flattened = categories.stream()
				.flatMap(category -> category.eventTypes().stream())
				.toList();
		Set<String> uniqueFlattened = new LinkedHashSet<>(flattened);

		assertThat(flattened).hasSize(150);
		assertThat(uniqueFlattened).hasSize(150);
		assertThat(WebhookEventCatalog.allowedEventTypes()).hasSize(150);
		assertThat(uniqueFlattened).containsExactlyInAnyOrderElementsOf(WebhookEventCatalog.allowedEventTypes());

		assertThat(WebhookEventCatalog.allowedEventTypes()).contains(
				"PASSKEY_LOGIN_SUCCESS",
				"REFRESH_TOKEN_REUSE_DETECTED",
				"BACKCHANNEL_LOGOUT_DELIVERED",
				"MFA_RECOVERY_CODES_REGENERATED",
				"TRUSTED_DEVICE_CREATED",
				"PASSKEY_REGISTERED",
				"USER_INVITED",
				"USERS_BULK_IMPORTED",
				"ORGANIZATION_CREATED",
				"ORGANIZATION_DOMAIN_VERIFIED",
				"ANY_ORGANIZATION_M2M_ACCESS_UPDATED",
				"PERMISSION_CREATED",
				"DELEGATED_ADMIN_GRANTED",
				"JWK_ROTATED",
				"IDP_CONFIGURED",
				"SCIM_TOKEN_CREATED",
				"ACCESS_MODE_UPDATED",
				"WAITLIST_APPROVED",
				"SECURITY_ALERT_RESOLVED",
				"REALM_FORWARD_AUTH_UPDATED"
		);
	}

	@Test
	void loopPreventionRealmLifecycleAndNoisyEventsRemainExcluded() {
		List<String> excluded = List.of(
				"WEBHOOK_CREATED",
				"WEBHOOK_UPDATED",
				"WEBHOOK_DELETED",
				"WEBHOOK_SECRET_ROTATED",
				"REALM_CREATED",
				"REALM_DELETED",
				"RATE_LIMIT_EXCEEDED",
				"IP_THROTTLE_BLOCKED",
				"SMTP_TEST_EMAIL_SENT",
				"EMAIL_TEMPLATE_TEST_SENT",
				"PASSWORD_RESET_REQUESTED",
				"EMAIL_MFA_CHALLENGE_SENT",
				"PASSWORDLESS_CHALLENGE_SENT",
				"VERIFICATION_CODE_SENT",
				"TRUSTED_DEVICE_BYPASSED_MFA",
				"HOME_REALM_DISCOVERY_ROUTED",
				"BACKCHANNEL_LOGOUT_ENQUEUED",
				"MFA_CHALLENGE_SUCCESS"
		);
		assertThat(excluded).hasSize(18);
		assertThat(excluded).allSatisfy(eventType -> {
			assertThat(WebhookEventCatalog.isOutboundAllowed(eventType)).isFalse();
			assertThat(WebhookEventCatalog.isValidSubscription(eventType)).isFalse();
		});
	}

}
