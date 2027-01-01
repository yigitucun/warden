package com.yigitucun.warden.cache;

import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import com.yigitucun.warden.AbstractModuleIntegrationTest;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.cache.infrastructure.PgCacheInvalidationListener;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.user.application.UserService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.modulith.test.ApplicationModuleTest;
import org.springframework.modulith.test.ApplicationModuleTest.BootstrapMode;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Sliced Spring Modulith integration test for the standalone {@code cache} module,
 * verifying PostgreSQL LISTEN/NOTIFY delivery without bootstrapping any other Warden module.
 */
@ApplicationModuleTest(mode = BootstrapMode.STANDALONE)
class CacheModuleIntegrationTest extends AbstractModuleIntegrationTest {

	@Autowired
	private CacheInvalidationService cacheInvalidationService;

	@Autowired
	private PgCacheInvalidationListener cacheInvalidationListener;

	@Autowired
	private PlatformTransactionManager transactionManager;

	@Autowired
	private ObjectProvider<RealmService> realmServiceProvider;

	@Autowired
	private ObjectProvider<UserService> userServiceProvider;

	@Test
	void bootstrapsCacheModuleInCompleteIsolation() {
		assertThat(this.cacheInvalidationService).isNotNull();
		assertThat(this.cacheInvalidationListener).isNotNull();
		assertThat(this.realmServiceProvider.getIfAvailable()).isNull();
		assertThat(this.userServiceProvider.getIfAvailable()).isNull();
	}

	@Test
	void publishesAndReceivesInvalidationOverPostgresNotify() throws Exception {
		assertThat(this.cacheInvalidationListener.awaitListening(Duration.ofSeconds(5))).isTrue();

		String cacheName = "mod-cache-" + UUID.randomUUID().toString().substring(0, 8);
		String markerKey = "key-" + UUID.randomUUID();
		CountDownLatch received = new CountDownLatch(1);
		AtomicReference<String> receivedKey = new AtomicReference<>();

		this.cacheInvalidationService.register(cacheName, key -> {
			if (markerKey.equals(key)) {
				receivedKey.set(key);
				received.countDown();
			}
		});

		TransactionTemplate txTemplate = new TransactionTemplate(this.transactionManager);
		txTemplate.executeWithoutResult(status -> this.cacheInvalidationService.publish(cacheName, markerKey));

		assertThat(received.await(5, TimeUnit.SECONDS)).isTrue();
		assertThat(receivedKey.get()).isEqualTo(markerKey);
	}

}
