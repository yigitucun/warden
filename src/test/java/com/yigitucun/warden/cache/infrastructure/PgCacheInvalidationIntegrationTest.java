package com.yigitucun.warden.cache.infrastructure;

import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import javax.sql.DataSource;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.infrastructure.RealmRepository;
import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.jdbc.autoconfigure.JdbcConnectionDetails;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;

class PgCacheInvalidationIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private RealmService nodeARealmService;

	@Autowired
	private RealmRepository realmRepository;

	@Autowired
	private CacheInvalidationService nodeACacheInvalidationService;

	@Autowired
	private JdbcConnectionDetails connectionDetails;

	@Autowired
	private PlatformTransactionManager transactionManager;

	@Autowired
	private DataSource dataSource;

	@Test
	void committedMutationEvictsSeparateNodeCacheAndDoesNotLeakHikariConnections() throws Exception {
		String slug = "pg-notify-" + UUID.randomUUID().toString().substring(0, 8);
		Realm created = this.nodeARealmService.create(slug, "Initial Name");

		// Simulate a second node with its own CacheInvalidationService, RealmService, and dedicated PG listener
		CacheInvalidationService nodeBInvalidation = new CacheInvalidationService(null, false);
		RealmService nodeBRealmService = new RealmService(this.realmRepository, nodeBInvalidation);
		CountDownLatch evictedLatch = new CountDownLatch(1);
		CacheInvalidationService trackingNodeBInvalidation = new CacheInvalidationService(null, false);
		trackingNodeBInvalidation.register("realm", key -> {
			nodeBInvalidation.dispatch("realm:" + key);
			if (key.equals(created.id() + "/" + slug)) {
				evictedLatch.countDown();
			}
		});

		PgCacheInvalidationListener nodeBListener = new PgCacheInvalidationListener(
				this.connectionDetails.getJdbcUrl(),
				this.connectionDetails.getUsername(),
				this.connectionDetails.getPassword(),
				trackingNodeBInvalidation,
				true,
				1_000,
				200L,
				2_000L
		);

		try {
			nodeBListener.start();
			assertThat(nodeBListener.awaitListening(Duration.ofSeconds(5))).isTrue();
			assertThat(nodeBListener.isRunning()).isTrue();
			assertThat(nodeBListener.isConnected()).isTrue();
			assertThat(nodeBListener.getReconnectCount()).isZero();
			assertThat(nodeBListener.getLastConnectedAt()).isNotNull();

			// Warm node B's Caffeine cache
			assertThat(nodeBRealmService.findByName(slug))
					.isPresent()
					.get()
					.extracting(Realm::displayName)
					.isEqualTo("Initial Name");

			// Mutate on node A (commits and executes pg_notify)
			this.nodeARealmService.update(created.id(), "Updated Name");

			// Node B receives PostgreSQL NOTIFY and evicts its Caffeine cache
			assertThat(evictedLatch.await(5, TimeUnit.SECONDS)).isTrue();
			assertThat(nodeBRealmService.findByName(slug))
					.isPresent()
					.get()
					.extracting(Realm::displayName)
					.isEqualTo("Updated Name");

			// Listener uses a dedicated connection outside HikariCP
			if (this.dataSource instanceof HikariDataSource hikari) {
				assertThat(hikari.getHikariPoolMXBean().getActiveConnections()).isZero();
			}
		}
		finally {
			long stopStartNanos = System.nanoTime();
			nodeBListener.stop();
			long stopElapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - stopStartNanos);
			assertThat(nodeBListener.isRunning()).isFalse();
			assertThat(stopElapsedMs).isLessThan(3_000L);
			this.nodeARealmService.delete(created.id());
		}
	}

	@Test
	void rolledBackTransactionDropsPgNotification() throws Exception {
		CopyOnWriteArrayList<String> receivedKeys = new CopyOnWriteArrayList<>();
		CountDownLatch committedLatch = new CountDownLatch(1);
		String rolledBackKey = "rollback-marker-" + UUID.randomUUID();
		String committedKey = "commit-marker-" + UUID.randomUUID();

		CacheInvalidationService listenerInvalidation = new CacheInvalidationService(null, false);
		listenerInvalidation.register("test-cache", key -> {
			receivedKeys.add(key);
			if (committedKey.equals(key)) {
				committedLatch.countDown();
			}
		});

		PgCacheInvalidationListener listener = new PgCacheInvalidationListener(
				this.connectionDetails.getJdbcUrl(),
				this.connectionDetails.getUsername(),
				this.connectionDetails.getPassword(),
				listenerInvalidation,
				true,
				1_000,
				200L,
				2_000L
		);

		try {
			listener.start();
			assertThat(listener.awaitListening(Duration.ofSeconds(5))).isTrue();

			TransactionTemplate txTemplate = new TransactionTemplate(this.transactionManager);

			// Publish inside a rolled-back transaction -> PostgreSQL must drop it
			txTemplate.executeWithoutResult(status -> {
				this.nodeACacheInvalidationService.publish("test-cache", rolledBackKey);
				status.setRollbackOnly();
			});

			// Publish inside a committed transaction -> arrives in order, proving earlier rollback was dropped
			txTemplate.executeWithoutResult(status ->
					this.nodeACacheInvalidationService.publish("test-cache", committedKey));

			assertThat(committedLatch.await(5, TimeUnit.SECONDS)).isTrue();
			assertThat(receivedKeys).containsExactly(committedKey);
		}
		finally {
			listener.stop();
			assertThat(listener.isRunning()).isFalse();
			assertThat(listener.isConnected()).isFalse();
		}
	}

	@Test
	void periodicHeartbeatAndSocketTimeoutNeverBreakIdleNotificationPolling() throws Exception {
		CountDownLatch receivedLatch = new CountDownLatch(1);
		String markerKey = "heartbeat-marker-" + UUID.randomUUID();
		CacheInvalidationService listenerInvalidation = new CacheInvalidationService(null, false);
		listenerInvalidation.register("heartbeat-cache", key -> {
			if (markerKey.equals(key)) {
				receivedLatch.countDown();
			}
		});

		PgCacheInvalidationListener listener = new PgCacheInvalidationListener(
				this.connectionDetails.getJdbcUrl(),
				this.connectionDetails.getUsername(),
				this.connectionDetails.getPassword(),
				listenerInvalidation,
				true,
				200,
				100L,
				1_000L,
				150L,
				5,
				null
		);

		try {
			listener.start();
			assertThat(listener.awaitListening(Duration.ofSeconds(5))).isTrue();
			assertThat(listener.isConnected()).isTrue();

			// Allow several idle getNotifications() + heartbeat cycles to run without disconnecting
			Thread.sleep(600L);
			assertThat(listener.isConnected()).isTrue();
			assertThat(listener.getReconnectCount()).isZero();

			TransactionTemplate txTemplate = new TransactionTemplate(this.transactionManager);
			txTemplate.executeWithoutResult(status ->
					this.nodeACacheInvalidationService.publish("heartbeat-cache", markerKey));

			assertThat(receivedLatch.await(5, TimeUnit.SECONDS)).isTrue();
			assertThat(listener.getReconnectCount()).isZero();
		}
		finally {
			listener.stop();
			assertThat(listener.isConnected()).isFalse();
		}
	}

}
