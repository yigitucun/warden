package com.yigitucun.warden.oauth2.application;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.oauth2.domain.BackChannelLogoutDelivery;
import com.yigitucun.warden.oauth2.domain.BackChannelLogoutDeliveryStatus;
import com.yigitucun.warden.oauth2.infrastructure.BackChannelLogoutDeliveryRepository;
import com.yigitucun.warden.oauth2.infrastructure.BackChannelLogoutDeliveryRepository.OutboxBacklogSnapshot;
import com.yigitucun.warden.oauth2.infrastructure.BackChannelLogoutHttpClient;
import com.yigitucun.warden.oauth2.infrastructure.BackChannelLogoutHttpClient.DeliveryHttpResult;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.web.WardenPublicUrl;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.SimpleTransactionStatus;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class BackChannelLogoutMetricsTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-12-30T12:00:00Z");

	@Test
	void recordsDeliveryDurationOutcomesAndCachedBacklogGauges() {
		BackChannelLogoutDeliveryRepository repository = mock(BackChannelLogoutDeliveryRepository.class);
		BackChannelLogoutTokenService tokenService = mock(BackChannelLogoutTokenService.class);
		BackChannelLogoutHttpClient httpClient = mock(BackChannelLogoutHttpClient.class);
		RealmService realmService = mock(RealmService.class);
		AuditLogService auditLogService = mock(AuditLogService.class);

		BackChannelLogoutProperties properties = new BackChannelLogoutProperties();
		properties.setMaxAttempts(3);
		properties.setBatchSize(10);

		Realm realm = Realm.create("acme", "Acme", FIXED_NOW);
		when(realmService.findById(realm.id())).thenReturn(Optional.of(realm));
		when(tokenService.createLogoutToken(any(), any(), any(), any(), any()))
				.thenReturn(new BackChannelLogoutTokenService.SignedLogoutToken("jwt-token", "jti-1"));

		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		BackChannelLogoutService service = new BackChannelLogoutService(
				repository,
				tokenService,
				httpClient,
				properties,
				realmService,
				auditLogService,
				new WardenPublicUrl("https://auth.example.com"),
				noOpTransactionManager(),
				Clock.fixed(FIXED_NOW, ZoneOffset.UTC),
				registry
		);

		BackChannelLogoutDelivery delivered = newDelivery(realm.id(), 1, 3);
		BackChannelLogoutDelivery retried = newDelivery(realm.id(), 1, 3);
		BackChannelLogoutDelivery permanentDead = newDelivery(realm.id(), 1, 3);

		when(repository.markDelivered(any(), any(), anyInt(), any(), anyInt(), any())).thenReturn(true);
		when(repository.markRetryScheduled(any(), any(), anyInt(), any(), any(), any(), any())).thenReturn(true);
		when(repository.markFailed(any(), any(), anyInt(), any(), any(), any())).thenReturn(true);

		// 1. Succeeded
		when(repository.claimDueDeliveries(any(), any(), anyInt())).thenReturn(List.of(delivered));
		when(httpClient.send(any(), any())).thenReturn(DeliveryHttpResult.delivered(200));
		service.processDueBatch();

		// 2. Retryable failure
		when(repository.claimDueDeliveries(any(), any(), anyInt())).thenReturn(List.of(retried));
		when(httpClient.send(any(), any()))
				.thenReturn(DeliveryHttpResult.retryableFailure(503, "Unavailable"));
		service.processDueBatch();

		// 3. Permanent failure -> dead
		when(repository.claimDueDeliveries(any(), any(), anyInt())).thenReturn(List.of(permanentDead));
		when(httpClient.send(any(), any()))
				.thenReturn(DeliveryHttpResult.permanentFailure(400, "Bad Request"));
		service.processDueBatch();

		Timer succeededTimer = registry.get(BackChannelLogoutService.METRIC_DELIVERY_DURATION)
				.tag("queue", BackChannelLogoutService.QUEUE_TAG_VALUE)
				.tag("outcome", BackChannelLogoutService.OUTCOME_SUCCEEDED)
				.timer();
		Timer retryTimer = registry.get(BackChannelLogoutService.METRIC_DELIVERY_DURATION)
				.tag("queue", BackChannelLogoutService.QUEUE_TAG_VALUE)
				.tag("outcome", BackChannelLogoutService.OUTCOME_RETRY)
				.timer();
		Timer deadTimer = registry.get(BackChannelLogoutService.METRIC_DELIVERY_DURATION)
				.tag("queue", BackChannelLogoutService.QUEUE_TAG_VALUE)
				.tag("outcome", BackChannelLogoutService.OUTCOME_DEAD)
				.timer();

		assertThat(succeededTimer.count()).isEqualTo(1L);
		assertThat(retryTimer.count()).isEqualTo(1L);
		assertThat(deadTimer.count()).isEqualTo(1L);

		Gauge dueCountGauge = registry.get(BackChannelLogoutService.METRIC_DUE_COUNT)
				.tag("queue", BackChannelLogoutService.QUEUE_TAG_VALUE)
				.gauge();
		Gauge oldestAgeGauge = registry.get(BackChannelLogoutService.METRIC_OLDEST_AGE_SECONDS)
				.tag("queue", BackChannelLogoutService.QUEUE_TAG_VALUE)
				.gauge();

		assertThat(dueCountGauge.value()).isZero();
		assertThat(oldestAgeGauge.value()).isZero();
		verify(repository, never()).findDueBacklog(any());

		when(repository.findDueBacklog(FIXED_NOW))
				.thenReturn(new OutboxBacklogSnapshot(2L, FIXED_NOW.minusSeconds(30)));
		service.refreshBacklogMetricsIfDue();
		service.refreshBacklogMetricsIfDue();

		assertThat(dueCountGauge.value()).isEqualTo(2.0);
		assertThat(oldestAgeGauge.value()).isEqualTo(30.0);
		verify(repository).findDueBacklog(FIXED_NOW);

		when(repository.findDueBacklog(FIXED_NOW)).thenReturn(new OutboxBacklogSnapshot(0L, null));
		service.refreshBacklogMetrics();
		assertThat(dueCountGauge.value()).isZero();
		assertThat(oldestAgeGauge.value()).isZero();
	}

	@Test
	void lostLeaseSkipsAuditAndOutcomeMetricsWhenFencedUpdateReturnsFalse() {
		BackChannelLogoutDeliveryRepository repository = mock(BackChannelLogoutDeliveryRepository.class);
		BackChannelLogoutTokenService tokenService = mock(BackChannelLogoutTokenService.class);
		BackChannelLogoutHttpClient httpClient = mock(BackChannelLogoutHttpClient.class);
		RealmService realmService = mock(RealmService.class);
		AuditLogService auditLogService = mock(AuditLogService.class);

		BackChannelLogoutProperties properties = new BackChannelLogoutProperties();
		properties.setMaxAttempts(3);
		properties.setBatchSize(10);

		Realm realm = Realm.create("acme", "Acme", FIXED_NOW);
		when(realmService.findById(realm.id())).thenReturn(Optional.of(realm));
		when(tokenService.createLogoutToken(any(), any(), any(), any(), any()))
				.thenReturn(new BackChannelLogoutTokenService.SignedLogoutToken("jwt-token", "jti-1"));

		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		BackChannelLogoutService service = new BackChannelLogoutService(
				repository,
				tokenService,
				httpClient,
				properties,
				realmService,
				auditLogService,
				new WardenPublicUrl("https://auth.example.com"),
				noOpTransactionManager(),
				Clock.fixed(FIXED_NOW, ZoneOffset.UTC),
				registry
		);

		when(repository.markDelivered(any(), any(), anyInt(), any(), anyInt(), any())).thenReturn(false);
		when(repository.markRetryScheduled(any(), any(), anyInt(), any(), any(), any(), any())).thenReturn(false);
		when(repository.markFailed(any(), any(), anyInt(), any(), any(), any())).thenReturn(false);

		when(repository.claimDueDeliveries(any(), any(), anyInt())).thenReturn(List.of(newDelivery(realm.id(), 1, 3)));
		when(httpClient.send(any(), any())).thenReturn(DeliveryHttpResult.delivered(200));
		service.processDueBatch();

		when(repository.claimDueDeliveries(any(), any(), anyInt())).thenReturn(List.of(newDelivery(realm.id(), 1, 3)));
		when(httpClient.send(any(), any())).thenReturn(DeliveryHttpResult.retryableFailure(503, "Unavailable"));
		service.processDueBatch();

		when(repository.claimDueDeliveries(any(), any(), anyInt())).thenReturn(List.of(newDelivery(realm.id(), 1, 3)));
		when(httpClient.send(any(), any())).thenReturn(DeliveryHttpResult.permanentFailure(400, "Bad Request"));
		service.processDueBatch();

		verify(auditLogService, never()).record(any(), any(), any(), any(), any(), any(), any(), any(), any());
		assertThat(registry.get(BackChannelLogoutService.METRIC_DELIVERY_DURATION)
				.tag("queue", BackChannelLogoutService.QUEUE_TAG_VALUE)
				.tag("outcome", BackChannelLogoutService.OUTCOME_SUCCEEDED)
				.timer().count()).isZero();
		assertThat(registry.get(BackChannelLogoutService.METRIC_DELIVERY_DURATION)
				.tag("queue", BackChannelLogoutService.QUEUE_TAG_VALUE)
				.tag("outcome", BackChannelLogoutService.OUTCOME_RETRY)
				.timer().count()).isZero();
		assertThat(registry.get(BackChannelLogoutService.METRIC_DELIVERY_DURATION)
				.tag("queue", BackChannelLogoutService.QUEUE_TAG_VALUE)
				.tag("outcome", BackChannelLogoutService.OUTCOME_DEAD)
				.timer().count()).isZero();
	}

	private static BackChannelLogoutDelivery newDelivery(UUID realmId, int attemptCount, int maxAttempts) {
		return new BackChannelLogoutDelivery(
				UUID.randomUUID(),
				realmId,
				UUID.randomUUID(),
				"rp-client",
				UUID.randomUUID(),
				"sid-1",
				"https://auth.example.com/realms/acme",
				"https://rp.example.com/backchannel-logout",
				"jti-initial",
				"user-sub",
				BackChannelLogoutDeliveryStatus.PENDING,
				attemptCount,
				maxAttempts,
				FIXED_NOW.plusSeconds(120),
				null,
				null,
				FIXED_NOW,
				null
		);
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
