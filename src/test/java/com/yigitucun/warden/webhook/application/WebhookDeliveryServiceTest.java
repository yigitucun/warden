package com.yigitucun.warden.webhook.application;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.jwk.application.EncryptionContext;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.webhook.domain.RealmWebhook;
import com.yigitucun.warden.webhook.domain.WebhookDelivery;
import com.yigitucun.warden.webhook.domain.WebhookDeliveryStatus;
import com.yigitucun.warden.webhook.infrastructure.RealmWebhookRepository;
import com.yigitucun.warden.webhook.infrastructure.WebhookDeliveryRepository;
import com.yigitucun.warden.webhook.infrastructure.WebhookDeliveryRepository.OutboxBacklogSnapshot;
import com.yigitucun.warden.webhook.infrastructure.WebhookHttpClient;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.SimpleTransactionStatus;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class WebhookDeliveryServiceTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-12-30T12:00:00Z");

	@Test
	void batchPreloadRejectsCrossRealmWebhookOwnershipMismatch() {
		RealmWebhookRepository webhookRepository = mock(RealmWebhookRepository.class);
		WebhookDeliveryRepository deliveryRepository = mock(WebhookDeliveryRepository.class);
		KeyEncryptionService keyEncryptionService = mock(KeyEncryptionService.class);
		RealmService realmService = mock(RealmService.class);
		WebhookHttpClient httpClient = mock(WebhookHttpClient.class);

		WebhookProperties properties = new WebhookProperties();
		properties.setMaxAttempts(3);
		properties.setBatchSize(10);

		UUID realmA = UUID.randomUUID();
		UUID realmB = UUID.randomUUID();
		UUID webhookId = UUID.randomUUID();
		UUID deliveryId = UUID.randomUUID();

		WebhookDelivery claimedDelivery = new WebhookDelivery(
				deliveryId,
				webhookId,
				realmA,
				UUID.randomUUID(),
				"USER_CREATED",
				"{}",
				WebhookDeliveryStatus.PENDING,
				1,
				FIXED_NOW.plusSeconds(120),
				null,
				null,
				null,
				FIXED_NOW
		);
		RealmWebhook otherRealmWebhook = new RealmWebhook(
				webhookId,
				realmB,
				"Other Realm Hook",
				"https://hooks.example.com/b",
				"v1:encrypted",
				true,
				List.of("USER_CREATED"),
				FIXED_NOW,
				FIXED_NOW
		);

		when(deliveryRepository.claimDueDeliveries(any(), any(), eq(3), eq(10)))
				.thenReturn(List.of(claimedDelivery));
		when(webhookRepository.findByIds(any())).thenReturn(List.of(otherRealmWebhook));

		WebhookDeliveryService service = new WebhookDeliveryService(
				webhookRepository,
				deliveryRepository,
				keyEncryptionService,
				realmService,
				httpClient,
				properties,
				noOpTransactionManager(),
				JsonMapper.builder().build(),
				Clock.fixed(FIXED_NOW, ZoneOffset.UTC)
		);

		int processed = service.processDueBatch();

		assertThat(processed).isEqualTo(1);
		verify(httpClient, never()).send(any(), any(), any(), any(), any());
		verify(deliveryRepository).markFailedOrDead(
				eq(realmA),
				eq(deliveryId),
				eq(WebhookDeliveryStatus.DEAD),
				eq(1),
				eq(FIXED_NOW),
				eq(null),
				eq("Webhook is disabled or no longer exists")
		);
	}

	@Test
	void processDueBatchDoesNotDoubleIncrementAttemptCountOnSuccessOrFailure() {
		RealmWebhookRepository webhookRepository = mock(RealmWebhookRepository.class);
		WebhookDeliveryRepository deliveryRepository = mock(WebhookDeliveryRepository.class);
		KeyEncryptionService keyEncryptionService = mock(KeyEncryptionService.class);
		RealmService realmService = mock(RealmService.class);
		WebhookHttpClient httpClient = mock(WebhookHttpClient.class);

		WebhookProperties properties = new WebhookProperties();
		properties.setMaxAttempts(3);
		properties.setBatchSize(10);

		UUID realmId = UUID.randomUUID();
		UUID webhookId = UUID.randomUUID();
		UUID deliveryId = UUID.randomUUID();

		WebhookDelivery claimedDelivery = new WebhookDelivery(
				deliveryId,
				webhookId,
				realmId,
				UUID.randomUUID(),
				"USER_CREATED",
				"{\"ok\":true}",
				WebhookDeliveryStatus.PENDING,
				2,
				FIXED_NOW.plusSeconds(120),
				null,
				null,
				null,
				FIXED_NOW
		);
		RealmWebhook webhook = new RealmWebhook(
				webhookId,
				realmId,
				"Acme Hook",
				"https://hooks.example.com/a",
				"v1:encrypted",
				true,
				List.of("USER_CREATED"),
				FIXED_NOW,
				FIXED_NOW
		);

		when(deliveryRepository.claimDueDeliveries(any(), any(), eq(3), eq(10)))
				.thenReturn(List.of(claimedDelivery));
		when(webhookRepository.findByIds(any())).thenReturn(List.of(webhook));
		when(keyEncryptionService.decrypt("v1:encrypted", EncryptionContext.webhookSecret(realmId, webhookId)))
				.thenReturn("whsec_test");
		when(httpClient.send(any(), any(), any(), any(), any()))
				.thenReturn(new WebhookHttpClient.DeliveryHttpResult(true, 200, null));

		WebhookDeliveryService service = new WebhookDeliveryService(
				webhookRepository,
				deliveryRepository,
				keyEncryptionService,
				realmService,
				httpClient,
				properties,
				noOpTransactionManager(),
				JsonMapper.builder().build(),
				Clock.fixed(FIXED_NOW, ZoneOffset.UTC)
		);

		assertThat(service.processDueBatch()).isEqualTo(1);
		verify(deliveryRepository).markSucceeded(eq(realmId), eq(deliveryId), eq(2), eq(200), eq(FIXED_NOW));
		verify(deliveryRepository, never()).markFailedOrDead(any(), any(), any(), anyInt(), any(), any(), any());
	}

	@Test
	void recordsDeliveryDurationByOutcomeAndCachedOutboxBacklogGaugesWithoutQueryingOnScrape() {
		RealmWebhookRepository webhookRepository = mock(RealmWebhookRepository.class);
		WebhookDeliveryRepository deliveryRepository = mock(WebhookDeliveryRepository.class);
		KeyEncryptionService keyEncryptionService = mock(KeyEncryptionService.class);
		RealmService realmService = mock(RealmService.class);
		WebhookHttpClient httpClient = mock(WebhookHttpClient.class);

		WebhookProperties properties = new WebhookProperties();
		properties.setMaxAttempts(3);
		properties.setBatchSize(10);

		UUID realmId = UUID.randomUUID();
		UUID webhookId = UUID.randomUUID();
		RealmWebhook webhook = new RealmWebhook(
				webhookId, realmId, "Metrics Hook", "https://hooks.example.com/events",
				"v1:encrypted", true, List.of("USER_CREATED"), FIXED_NOW, FIXED_NOW
		);
		when(webhookRepository.findByIds(any())).thenReturn(List.of(webhook));
		when(keyEncryptionService.decrypt("v1:encrypted", EncryptionContext.webhookSecret(realmId, webhookId)))
				.thenReturn("whsec_metrics");

		WebhookDelivery succeededDelivery = new WebhookDelivery(
				UUID.randomUUID(), webhookId, realmId, UUID.randomUUID(), "USER_CREATED", "{}",
				WebhookDeliveryStatus.PENDING, 1, FIXED_NOW.plusSeconds(120), null, null, null, FIXED_NOW
		);
		WebhookDelivery retryDelivery = new WebhookDelivery(
				UUID.randomUUID(), webhookId, realmId, UUID.randomUUID(), "USER_CREATED", "{}",
				WebhookDeliveryStatus.PENDING, 1, FIXED_NOW.plusSeconds(120), null, null, null, FIXED_NOW
		);
		WebhookDelivery deadDelivery = new WebhookDelivery(
				UUID.randomUUID(), webhookId, realmId, UUID.randomUUID(), "USER_CREATED", "{}",
				WebhookDeliveryStatus.PENDING, 3, FIXED_NOW.plusSeconds(120), null, null, null, FIXED_NOW
		);

		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		WebhookDeliveryService service = new WebhookDeliveryService(
				webhookRepository,
				null,
				deliveryRepository,
				keyEncryptionService,
				realmService,
				httpClient,
				properties,
				noOpTransactionManager(),
				JsonMapper.builder().build(),
				Clock.fixed(FIXED_NOW, ZoneOffset.UTC),
				registry
		);

		// 1. Succeeded
		when(deliveryRepository.markSucceeded(any(), any(), anyInt(), anyInt(), any())).thenReturn(true);
		when(deliveryRepository.markFailedOrDead(any(), any(), any(), anyInt(), any(), any(), any())).thenReturn(true);
		when(deliveryRepository.claimDueDeliveries(any(), any(), eq(3), eq(10))).thenReturn(List.of(succeededDelivery));
		when(httpClient.send(any(), any(), any(), any(), any()))
				.thenReturn(new WebhookHttpClient.DeliveryHttpResult(true, 200, null));
		service.processDueBatch();

		// 2. Retry (attempt 1 < maxAttempts 3)
		when(deliveryRepository.claimDueDeliveries(any(), any(), eq(3), eq(10))).thenReturn(List.of(retryDelivery));
		when(httpClient.send(any(), any(), any(), any(), any()))
				.thenReturn(new WebhookHttpClient.DeliveryHttpResult(false, 503, "Service Unavailable"));
		service.processDueBatch();

		// 3. Dead (attempt 3 >= maxAttempts 3)
		when(deliveryRepository.claimDueDeliveries(any(), any(), eq(3), eq(10))).thenReturn(List.of(deadDelivery));
		service.processDueBatch();

		Timer succeededTimer = registry.get(WebhookDeliveryService.METRIC_DELIVERY_DURATION)
				.tag("queue", WebhookDeliveryService.QUEUE_TAG_VALUE)
				.tag("outcome", WebhookDeliveryService.OUTCOME_SUCCEEDED)
				.timer();
		Timer retryTimer = registry.get(WebhookDeliveryService.METRIC_DELIVERY_DURATION)
				.tag("queue", WebhookDeliveryService.QUEUE_TAG_VALUE)
				.tag("outcome", WebhookDeliveryService.OUTCOME_RETRY)
				.timer();
		Timer deadTimer = registry.get(WebhookDeliveryService.METRIC_DELIVERY_DURATION)
				.tag("queue", WebhookDeliveryService.QUEUE_TAG_VALUE)
				.tag("outcome", WebhookDeliveryService.OUTCOME_DEAD)
				.timer();

		assertThat(succeededTimer.count()).isEqualTo(1L);
		assertThat(retryTimer.count()).isEqualTo(1L);
		assertThat(deadTimer.count()).isEqualTo(1L);

		// Cached backlog gauges: reading them multiple times must NOT hit the repository
		Gauge dueCountGauge = registry.get(WebhookDeliveryService.METRIC_DUE_COUNT)
				.tag("queue", WebhookDeliveryService.QUEUE_TAG_VALUE)
				.gauge();
		Gauge oldestAgeGauge = registry.get(WebhookDeliveryService.METRIC_OLDEST_AGE_SECONDS)
				.tag("queue", WebhookDeliveryService.QUEUE_TAG_VALUE)
				.gauge();

		assertThat(dueCountGauge.value()).isZero();
		assertThat(oldestAgeGauge.value()).isZero();
		verify(deliveryRepository, never()).findDueBacklog(any());

		// Refresh with 4 due items, oldest created 45 seconds ago
		when(deliveryRepository.findDueBacklog(FIXED_NOW))
				.thenReturn(new OutboxBacklogSnapshot(4L, FIXED_NOW.minusSeconds(45)));
		service.refreshBacklogMetricsIfDue();
		// Second immediate call is throttled
		service.refreshBacklogMetricsIfDue();

		assertThat(dueCountGauge.value()).isEqualTo(4.0);
		assertThat(oldestAgeGauge.value()).isEqualTo(45.0);
		// Reading gauges again never queries the repository
		assertThat(dueCountGauge.value()).isEqualTo(4.0);
		verify(deliveryRepository).findDueBacklog(FIXED_NOW);

		// Empty backlog resets oldest age to 0
		when(deliveryRepository.findDueBacklog(FIXED_NOW))
				.thenReturn(new OutboxBacklogSnapshot(0L, null));
		service.refreshBacklogMetrics();
		assertThat(dueCountGauge.value()).isZero();
		assertThat(oldestAgeGauge.value()).isZero();
	}

	@Test
	void lostLeaseSkipsOutcomeMetricsWhenFencedUpdateReturnsFalse() {
		RealmWebhookRepository webhookRepository = mock(RealmWebhookRepository.class);
		WebhookDeliveryRepository deliveryRepository = mock(WebhookDeliveryRepository.class);
		KeyEncryptionService keyEncryptionService = mock(KeyEncryptionService.class);
		RealmService realmService = mock(RealmService.class);
		WebhookHttpClient httpClient = mock(WebhookHttpClient.class);

		WebhookProperties properties = new WebhookProperties();
		properties.setMaxAttempts(3);
		properties.setBatchSize(10);

		UUID realmId = UUID.randomUUID();
		UUID webhookId = UUID.randomUUID();
		RealmWebhook webhook = new RealmWebhook(
				webhookId, realmId, "Fenced Hook", "https://hooks.example.com/events",
				"v1:encrypted", true, List.of("USER_CREATED"), FIXED_NOW, FIXED_NOW
		);
		when(webhookRepository.findByIds(any())).thenReturn(List.of(webhook));
		when(keyEncryptionService.decrypt("v1:encrypted", EncryptionContext.webhookSecret(realmId, webhookId)))
				.thenReturn("whsec_fenced");

		WebhookDelivery deliveryA = new WebhookDelivery(
				UUID.randomUUID(), webhookId, realmId, UUID.randomUUID(), "USER_CREATED", "{}",
				WebhookDeliveryStatus.PENDING, 1, FIXED_NOW.plusSeconds(120), null, null, null, FIXED_NOW
		);
		WebhookDelivery deliveryB = new WebhookDelivery(
				UUID.randomUUID(), webhookId, realmId, UUID.randomUUID(), "USER_CREATED", "{}",
				WebhookDeliveryStatus.PENDING, 1, FIXED_NOW.plusSeconds(120), null, null, null, FIXED_NOW
		);

		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		WebhookDeliveryService service = new WebhookDeliveryService(
				webhookRepository,
				null,
				deliveryRepository,
				keyEncryptionService,
				realmService,
				httpClient,
				properties,
				noOpTransactionManager(),
				JsonMapper.builder().build(),
				Clock.fixed(FIXED_NOW, ZoneOffset.UTC),
				registry
		);

		when(deliveryRepository.markSucceeded(any(), any(), anyInt(), anyInt(), any())).thenReturn(false);
		when(deliveryRepository.markFailedOrDead(any(), any(), any(), anyInt(), any(), any(), any())).thenReturn(false);

		when(deliveryRepository.claimDueDeliveries(any(), any(), eq(3), eq(10))).thenReturn(List.of(deliveryA));
		when(httpClient.send(any(), any(), any(), any(), any()))
				.thenReturn(new WebhookHttpClient.DeliveryHttpResult(true, 200, null));
		service.processDueBatch();

		when(deliveryRepository.claimDueDeliveries(any(), any(), eq(3), eq(10))).thenReturn(List.of(deliveryB));
		when(httpClient.send(any(), any(), any(), any(), any()))
				.thenReturn(new WebhookHttpClient.DeliveryHttpResult(false, 503, "Unavailable"));
		service.processDueBatch();

		assertThat(registry.get(WebhookDeliveryService.METRIC_DELIVERY_DURATION)
				.tag("queue", WebhookDeliveryService.QUEUE_TAG_VALUE)
				.tag("outcome", WebhookDeliveryService.OUTCOME_SUCCEEDED)
				.timer().count()).isZero();
		assertThat(registry.get(WebhookDeliveryService.METRIC_DELIVERY_DURATION)
				.tag("queue", WebhookDeliveryService.QUEUE_TAG_VALUE)
				.tag("outcome", WebhookDeliveryService.OUTCOME_RETRY)
				.timer().count()).isZero();
		assertThat(registry.get(WebhookDeliveryService.METRIC_DELIVERY_DURATION)
				.tag("queue", WebhookDeliveryService.QUEUE_TAG_VALUE)
				.tag("outcome", WebhookDeliveryService.OUTCOME_DEAD)
				.timer().count()).isZero();
	}

	private static PlatformTransactionManager noOpTransactionManager() {
		return new PlatformTransactionManager() {
			@Override
			public TransactionStatus getTransaction(TransactionDefinition definition) {
				return new SimpleTransactionStatus();
			}

			@Override
			public void commit(TransactionStatus status) {
			}

			@Override
			public void rollback(TransactionStatus status) {
			}
		};
	}

}
