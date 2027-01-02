package com.yigitucun.warden.cache.infrastructure;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.Properties;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import com.yigitucun.warden.cache.application.CacheInvalidationService;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.postgresql.PGConnection;
import org.postgresql.PGNotification;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.Status;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class PgCacheInvalidationListenerTest {

	@Test
	void heartbeatFailureClosesBrokenConnectionReconnectsAndInvalidatesAllLocalCaches() throws Exception {
		CacheInvalidationService invalidationService = mock(CacheInvalidationService.class);

		Connection firstConnection = mock(Connection.class);
		Statement firstStatement = mock(Statement.class);
		PGConnection firstPg = mock(PGConnection.class);
		when(firstConnection.createStatement()).thenReturn(firstStatement);
		when(firstConnection.unwrap(PGConnection.class)).thenReturn(firstPg);
		when(firstPg.getNotifications(anyInt())).thenAnswer(invocation -> {
			Thread.sleep(30);
			return new PGNotification[0];
		});
		CountDownLatch firstHeartbeatFailed = new CountDownLatch(1);
		AtomicBoolean disconnectedDuringReconnect = new AtomicBoolean(false);
		when(firstConnection.isValid(5)).thenAnswer(invocation -> {
			firstHeartbeatFailed.countDown();
			return false;
		});

		Connection secondConnection = mock(Connection.class);
		Statement secondStatement = mock(Statement.class);
		PGConnection secondPg = mock(PGConnection.class);
		CountDownLatch secondConnected = new CountDownLatch(1);
		when(secondConnection.createStatement()).thenReturn(secondStatement);
		when(secondConnection.unwrap(PGConnection.class)).thenReturn(secondPg);
		when(secondConnection.isValid(5)).thenReturn(true);
		when(secondPg.getNotifications(anyInt())).thenAnswer(invocation -> {
			secondConnected.countDown();
			Thread.sleep(30);
			return new PGNotification[0];
		});

		AtomicInteger openCount = new AtomicInteger(0);
		PgCacheInvalidationListener[] listenerRef = new PgCacheInvalidationListener[1];
		PgCacheInvalidationListener listener = new PgCacheInvalidationListener(
				"jdbc:postgresql://localhost:5432/warden",
				"warden",
				"secret",
				invalidationService,
				true,
				25,
				50L,
				200L,
				40L,
				5,
				() -> {
					int attempt = openCount.incrementAndGet();
					if (attempt == 1) {
						return firstConnection;
					}
					disconnectedDuringReconnect.set(!listenerRef[0].isConnected());
					return secondConnection;
				}
		);
		listenerRef[0] = listener;

		assertThat(listener.isConnected()).isFalse();
		assertThat(listener.getReconnectCount()).isZero();
		assertThat(listener.getLastConnectedAt()).isNull();

		try {
			listener.start();
			assertThat(listener.awaitListening(Duration.ofSeconds(3))).isTrue();
			assertThat(firstHeartbeatFailed.await(3, TimeUnit.SECONDS)).isTrue();
			assertThat(secondConnected.await(3, TimeUnit.SECONDS)).isTrue();

			awaitCondition(listener::isConnected, 2_000L);
			assertThat(disconnectedDuringReconnect.get()).isTrue();
			assertThat(listener.getReconnectCount()).isEqualTo(1L);
			Instant lastConnectedAt = listener.getLastConnectedAt();
			assertThat(lastConnectedAt).isNotNull();

			verify(firstConnection, atLeastOnce()).close();
			verify(invalidationService, atLeastOnce()).invalidateAllLocal();
		}
		finally {
			listener.stop();
			assertThat(listener.isRunning()).isFalse();
			assertThat(listener.isConnected()).isFalse();
			verify(secondConnection, atLeastOnce()).close();
		}
	}

	@Test
	void sqlExceptionDuringPollDisconnectsReconnectsAndFlushesLocalCaches() throws Exception {
		CacheInvalidationService invalidationService = mock(CacheInvalidationService.class);

		Connection firstConnection = mock(Connection.class);
		Statement firstStatement = mock(Statement.class);
		PGConnection firstPg = mock(PGConnection.class);
		when(firstConnection.createStatement()).thenReturn(firstStatement);
		when(firstConnection.unwrap(PGConnection.class)).thenReturn(firstPg);
		when(firstPg.getNotifications(anyInt())).thenThrow(new SQLException("Connection reset by peer"));

		Connection secondConnection = mock(Connection.class);
		Statement secondStatement = mock(Statement.class);
		PGConnection secondPg = mock(PGConnection.class);
		CountDownLatch secondListening = new CountDownLatch(1);
		when(secondConnection.createStatement()).thenReturn(secondStatement);
		when(secondConnection.unwrap(PGConnection.class)).thenReturn(secondPg);
		when(secondConnection.isValid(anyInt())).thenReturn(true);
		when(secondPg.getNotifications(anyInt())).thenAnswer(invocation -> {
			secondListening.countDown();
			Thread.sleep(30);
			return new PGNotification[0];
		});

		AtomicInteger openCount = new AtomicInteger(0);
		PgCacheInvalidationListener listener = new PgCacheInvalidationListener(
				"jdbc:postgresql://localhost:5432/warden",
				"warden",
				"secret",
				invalidationService,
				true,
				25,
				30L,
				200L,
				30_000L,
				5,
				() -> openCount.incrementAndGet() == 1 ? firstConnection : secondConnection
		);

		try {
			listener.start();
			assertThat(secondListening.await(3, TimeUnit.SECONDS)).isTrue();
			awaitCondition(listener::isConnected, 2_000L);
			assertThat(listener.getReconnectCount()).isEqualTo(1L);
			verify(firstConnection, atLeastOnce()).close();
			verify(invalidationService).invalidateAllLocal();
		}
		finally {
			listener.stop();
			assertThat(listener.isConnected()).isFalse();
		}
	}

	@Test
	void initialConnectionFailureFollowedByConnectInvalidatesAllLocalCaches() throws Exception {
		CacheInvalidationService invalidationService = mock(CacheInvalidationService.class);

		Connection recoveredConnection = mock(Connection.class);
		Statement recoveredStatement = mock(Statement.class);
		PGConnection recoveredPg = mock(PGConnection.class);
		CountDownLatch connectedLatch = new CountDownLatch(1);
		when(recoveredConnection.createStatement()).thenReturn(recoveredStatement);
		when(recoveredConnection.unwrap(PGConnection.class)).thenReturn(recoveredPg);
		when(recoveredConnection.isValid(anyInt())).thenReturn(true);
		when(recoveredPg.getNotifications(anyInt())).thenAnswer(invocation -> {
			connectedLatch.countDown();
			Thread.sleep(30);
			return new PGNotification[0];
		});

		AtomicInteger attempts = new AtomicInteger(0);
		PgCacheInvalidationListener listener = new PgCacheInvalidationListener(
				"jdbc:postgresql://localhost:5432/warden",
				"warden",
				"secret",
				invalidationService,
				true,
				25,
				30L,
				200L,
				30_000L,
				5,
				() -> {
					if (attempts.incrementAndGet() == 1) {
						throw new SQLException("Initial PostgreSQL outage");
					}
					return recoveredConnection;
				}
		);

		try {
			listener.start();
			assertThat(connectedLatch.await(3, TimeUnit.SECONDS)).isTrue();
			awaitCondition(listener::isConnected, 2_000L);
			assertThat(attempts.get()).isEqualTo(2);
			assertThat(listener.getReconnectCount()).isZero();
			verify(invalidationService).invalidateAllLocal();
		}
		finally {
			listener.stop();
		}
	}

	@Test
	void buildConnectionPropertiesSetsSafeSocketTimeoutAbovePollInterval() {
		CacheInvalidationService invalidationService = mock(CacheInvalidationService.class);
		PgCacheInvalidationListener listener = new PgCacheInvalidationListener(
				"jdbc:postgresql://localhost:5432/warden",
				"warden",
				"secret",
				invalidationService,
				true
		);

		Properties props = listener.buildConnectionProperties();
		assertThat(props.getProperty("ApplicationName")).isEqualTo("warden-cache-listener");
		assertThat(props.getProperty("tcpKeepAlive")).isEqualTo("true");
		assertThat(props.getProperty("connectTimeout")).isEqualTo("10");
		assertThat(Integer.parseInt(props.getProperty("socketTimeout"))).isGreaterThanOrEqualTo(15);
		verify(invalidationService, never()).invalidateAllLocal();
	}

	@Test
	void recordsConnectedGaugeReconnectsSanitizedNotificationTagsAndHealthIndicatorTransitions() throws Exception {
		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		CacheInvalidationService invalidationService = mock(CacheInvalidationService.class);

		PGNotification realmNote = mock(PGNotification.class);
		when(realmNote.getName()).thenReturn(CacheInvalidationService.CHANNEL_NAME);
		when(realmNote.getParameter()).thenReturn("realm:1234/acme");

		PGNotification unknownNote = mock(PGNotification.class);
		when(unknownNote.getName()).thenReturn(CacheInvalidationService.CHANNEL_NAME);
		when(unknownNote.getParameter()).thenReturn("rogue-tenant-42:secret");

		PGNotification malformedNote = mock(PGNotification.class);
		when(malformedNote.getName()).thenReturn(CacheInvalidationService.CHANNEL_NAME);
		when(malformedNote.getParameter()).thenReturn("not-valid-payload");

		Connection firstConnection = mock(Connection.class);
		Statement firstStatement = mock(Statement.class);
		PGConnection firstPg = mock(PGConnection.class);
		AtomicInteger firstPolls = new AtomicInteger(0);
		when(firstConnection.createStatement()).thenReturn(firstStatement);
		when(firstConnection.unwrap(PGConnection.class)).thenReturn(firstPg);
		when(firstConnection.isValid(anyInt())).thenReturn(true);
		when(firstPg.getNotifications(anyInt())).thenAnswer(invocation -> {
			if (firstPolls.incrementAndGet() == 1) {
				return new PGNotification[] { realmNote, unknownNote, malformedNote };
			}
			throw new SQLException("Simulated drop");
		});

		Connection secondConnection = mock(Connection.class);
		Statement secondStatement = mock(Statement.class);
		PGConnection secondPg = mock(PGConnection.class);
		CountDownLatch secondConnected = new CountDownLatch(1);
		when(secondConnection.createStatement()).thenReturn(secondStatement);
		when(secondConnection.unwrap(PGConnection.class)).thenReturn(secondPg);
		when(secondConnection.isValid(anyInt())).thenReturn(true);
		when(secondPg.getNotifications(anyInt())).thenAnswer(invocation -> {
			secondConnected.countDown();
			Thread.sleep(30);
			return new PGNotification[0];
		});

		AtomicInteger openCount = new AtomicInteger(0);
		PgCacheInvalidationListener listener = new PgCacheInvalidationListener(
				"jdbc:postgresql://localhost:5432/warden",
				"warden",
				"secret",
				invalidationService,
				true,
				25,
				30L,
				200L,
				30_000L,
				5,
				() -> openCount.incrementAndGet() == 1 ? firstConnection : secondConnection,
				registry
		);
		PgCacheInvalidationHealthIndicator healthIndicator = new PgCacheInvalidationHealthIndicator(listener);

		Gauge connectedGauge = registry.get(PgCacheInvalidationListener.METRIC_CONNECTED).gauge();
		Counter reconnectsCounter = registry.get(PgCacheInvalidationListener.METRIC_RECONNECTS).counter();

		// Before start: disconnected -> gauge 0.0 and health DOWN
		assertThat(connectedGauge.value()).isZero();
		Health initialHealth = healthIndicator.health();
		assertThat(initialHealth.getStatus()).isEqualTo(Status.DOWN);
		assertThat(initialHealth.getDetails()).containsEntry("connected", false);
		assertThat(initialHealth.getDetails()).containsEntry("reconnectCount", 0L);
		assertThat(initialHealth.getDetails()).containsEntry("lastConnectedAt", "none");

		try {
			listener.start();
			assertThat(secondConnected.await(3, TimeUnit.SECONDS)).isTrue();
			awaitCondition(listener::isConnected, 2_000L);

			assertThat(connectedGauge.value()).isEqualTo(1.0);
			assertThat(reconnectsCounter.count()).isEqualTo(1.0);
			assertThat(registry.get(PgCacheInvalidationListener.METRIC_NOTIFICATIONS)
					.tag("cache", "realm").counter().count()).isEqualTo(1.0);
			assertThat(registry.get(PgCacheInvalidationListener.METRIC_NOTIFICATIONS)
					.tag("cache", PgCacheInvalidationListener.UNKNOWN_CACHE_TAG).counter().count()).isEqualTo(2.0);
			assertThat(registry.find(PgCacheInvalidationListener.METRIC_NOTIFICATIONS)
					.tag("cache", "rogue-tenant-42").counter()).isNull();

			Health upHealth = healthIndicator.health();
			assertThat(upHealth.getStatus()).isEqualTo(Status.UP);
			assertThat(upHealth.getDetails()).containsEntry("connected", true);
			assertThat(upHealth.getDetails()).containsEntry("reconnectCount", 1L);
			assertThat(upHealth.getDetails().get("lastConnectedAt")).isNotEqualTo("none");
		}
		finally {
			listener.stop();
		}

		// After stop: disconnected -> gauge 0.0 and health DOWN
		assertThat(connectedGauge.value()).isZero();
		Health stoppedHealth = healthIndicator.health();
		assertThat(stoppedHealth.getStatus()).isEqualTo(Status.DOWN);
		assertThat(stoppedHealth.getDetails()).containsEntry("connected", false);
	}

	@Test
	void healthIndicatorReportsUpWhenPgNotifyIsDisabled() {
		CacheInvalidationService invalidationService = mock(CacheInvalidationService.class);
		PgCacheInvalidationListener disabledListener = new PgCacheInvalidationListener(
				"jdbc:postgresql://localhost:5432/warden",
				"warden",
				"secret",
				invalidationService,
				false
		);
		PgCacheInvalidationHealthIndicator indicator = new PgCacheInvalidationHealthIndicator(disabledListener);

		Health health = indicator.health();
		assertThat(health.getStatus()).isEqualTo(Status.UP);
		assertThat(PgCacheInvalidationListener.resolveNotificationCacheTag("super-admin:00000000-0000-0000-0000-000000000001"))
				.isEqualTo(CacheInvalidationService.CACHE_SUPER_ADMIN);
		assertThat(health.getDetails())
				.containsEntry("enabled", false)
				.containsEntry("connected", false)
				.containsEntry("reconnectCount", 0L)
				.containsEntry("lastConnectedAt", "none");
	}

	private static void awaitCondition(java.util.function.BooleanSupplier condition, long timeoutMs)
			throws InterruptedException {
		long deadline = System.currentTimeMillis() + timeoutMs;
		while (System.currentTimeMillis() < deadline) {
			if (condition.getAsBoolean()) {
				return;
			}
			Thread.sleep(20);
		}
		assertThat(condition.getAsBoolean()).as("Condition not met within " + timeoutMs + " ms").isTrue();
	}

}
