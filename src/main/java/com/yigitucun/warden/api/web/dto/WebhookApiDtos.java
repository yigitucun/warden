package com.yigitucun.warden.api.web.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.webhook.domain.RealmWebhook;
import com.yigitucun.warden.webhook.domain.WebhookDelivery;

public final class WebhookApiDtos {

	private WebhookApiDtos() {
	}

	public record CreateWebhookRequest(
			String name,
			String targetUrl,
			Boolean enabled,
			List<String> eventTypes
	) {
	}

	public record UpdateWebhookRequest(
			String name,
			String targetUrl,
			Boolean enabled,
			List<String> eventTypes
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record WebhookResponse(
			UUID id,
			String name,
			String targetUrl,
			boolean enabled,
			List<String> eventTypes,
			Instant createdAt,
			Instant updatedAt
	) {

		public WebhookResponse {
			eventTypes = eventTypes == null ? List.of() : List.copyOf(eventTypes);
		}

		public static WebhookResponse from(RealmWebhook webhook) {
			return new WebhookResponse(
					webhook.id(),
					webhook.name(),
					webhook.targetUrl(),
					webhook.enabled(),
					webhook.eventTypes(),
					webhook.createdAt(),
					webhook.updatedAt()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record WebhookCreatedResponse(
			UUID id,
			String name,
			String targetUrl,
			boolean enabled,
			String signingSecret,
			List<String> eventTypes,
			Instant createdAt,
			Instant updatedAt
	) {

		public WebhookCreatedResponse {
			eventTypes = eventTypes == null ? List.of() : List.copyOf(eventTypes);
		}

		public static WebhookCreatedResponse from(RealmWebhook webhook, String signingSecret) {
			return new WebhookCreatedResponse(
					webhook.id(),
					webhook.name(),
					webhook.targetUrl(),
					webhook.enabled(),
					signingSecret,
					webhook.eventTypes(),
					webhook.createdAt(),
					webhook.updatedAt()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record WebhookSecretRotationResponse(
			UUID id,
			String name,
			String signingSecret,
			Instant updatedAt
	) {

		public static WebhookSecretRotationResponse from(RealmWebhook webhook, String signingSecret) {
			return new WebhookSecretRotationResponse(
					webhook.id(),
					webhook.name(),
					signingSecret,
					webhook.updatedAt()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record WebhookDeliveryResponse(
			UUID id,
			UUID webhookId,
			UUID eventId,
			String eventType,
			String status,
			int attemptCount,
			Instant nextAttemptAt,
			Integer lastHttpStatus,
			String lastError,
			Instant deliveredAt,
			Instant createdAt,
			boolean retryable
	) {

		public static WebhookDeliveryResponse from(WebhookDelivery delivery) {
			return new WebhookDeliveryResponse(
					delivery.id(),
					delivery.webhookId(),
					delivery.eventId(),
					delivery.eventType(),
					delivery.status() != null ? delivery.status().name() : null,
					delivery.attemptCount(),
					delivery.nextAttemptAt(),
					delivery.lastHttpStatus(),
					delivery.lastError(),
					delivery.deliveredAt(),
					delivery.createdAt(),
					delivery.isRetryable()
			);
		}

	}

}
