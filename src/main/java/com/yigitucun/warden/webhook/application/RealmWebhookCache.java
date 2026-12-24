package com.yigitucun.warden.webhook.application;

import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.webhook.domain.RealmWebhook;
import com.yigitucun.warden.webhook.infrastructure.RealmWebhookRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Bounded Caffeine cache for enabled realm webhooks backed by PostgreSQL LISTEN/NOTIFY
 * and {@code afterCommit} local invalidation (following the {@code RealmSmtpService} pattern).
 *
 * <p>Avoids hitting PostgreSQL on every audit/login event for realms with no enabled webhooks,
 * while bypassing the cache if the current transaction itself has modified webhooks for that realm.
 */
@Service
public class RealmWebhookCache {

	private static final long CACHE_MAX_SIZE = 2_000;
	private static final Duration CACHE_TTL = Duration.ofMinutes(2);
	private static final Object TX_MODIFIED_REALMS_KEY = new Object();

	private final RealmWebhookRepository webhookRepository;
	private final CacheInvalidationService cacheInvalidationService;
	private final TransactionOperations readTx;
	private final AtomicLong cacheVersion = new AtomicLong();
	private final Cache<UUID, List<RealmWebhook>> enabledByRealmCache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.build();

	@Autowired
	public RealmWebhookCache(
			RealmWebhookRepository webhookRepository,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this.webhookRepository = webhookRepository;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.readTx = createReadTx(transactionManager);
		this.cacheInvalidationService.register(
				CacheInvalidationService.CACHE_REALM_WEBHOOK,
				this::handleRemoteInvalidation
		);
	}

	public RealmWebhookCache(
			RealmWebhookRepository webhookRepository,
			CacheInvalidationService cacheInvalidationService
	) {
		this(webhookRepository, cacheInvalidationService, null);
	}

	public List<RealmWebhook> findEnabledByRealm(UUID realmId) {
		if (realmId == null) {
			return List.of();
		}
		if (isRealmModifiedInCurrentTransaction(realmId)) {
			return List.copyOf(this.webhookRepository.findEnabledByRealmId(realmId));
		}
		List<RealmWebhook> cached = this.enabledByRealmCache.getIfPresent(realmId);
		if (cached != null) {
			return cached;
		}
		long version = this.cacheVersion.get();
		List<RealmWebhook> loaded = TransactionSynchronizationManager.isActualTransactionActive()
				? List.copyOf(this.webhookRepository.findEnabledByRealmId(realmId))
				: List.copyOf(this.readTx.execute(status -> this.webhookRepository.findEnabledByRealmId(realmId)));
		if (this.cacheVersion.get() == version) {
			this.enabledByRealmCache.put(realmId, loaded);
		}
		return loaded;
	}

	public void evict(UUID realmId) {
		if (realmId == null) {
			return;
		}
		markRealmModifiedInCurrentTransaction(realmId);
		this.cacheInvalidationService.publish(CacheInvalidationService.CACHE_REALM_WEBHOOK, realmId.toString());
		CacheInvalidationService.runAfterCommit(() -> {
			this.cacheVersion.incrementAndGet();
			this.enabledByRealmCache.invalidate(realmId);
		});
	}

	public void clearCache() {
		this.cacheVersion.incrementAndGet();
		this.enabledByRealmCache.invalidateAll();
	}

	private void handleRemoteInvalidation(String key) {
		if (CacheInvalidationPayload.WILDCARD.equals(key)) {
			clearCache();
			return;
		}
		try {
			UUID realmId = UUID.fromString(key);
			this.cacheVersion.incrementAndGet();
			this.enabledByRealmCache.invalidate(realmId);
		}
		catch (IllegalArgumentException ignored) {
		}
	}

	@SuppressWarnings("unchecked")
	private static boolean isRealmModifiedInCurrentTransaction(UUID realmId) {
		if (!TransactionSynchronizationManager.isSynchronizationActive()) {
			return false;
		}
		Set<UUID> modified = (Set<UUID>) TransactionSynchronizationManager.getResource(TX_MODIFIED_REALMS_KEY);
		return modified != null && modified.contains(realmId);
	}

	@SuppressWarnings("unchecked")
	private static void markRealmModifiedInCurrentTransaction(UUID realmId) {
		if (!TransactionSynchronizationManager.isSynchronizationActive()
				|| !TransactionSynchronizationManager.isActualTransactionActive()) {
			return;
		}
		Set<UUID> modified = (Set<UUID>) TransactionSynchronizationManager.getResource(TX_MODIFIED_REALMS_KEY);
		if (modified == null) {
			modified = new HashSet<>();
			TransactionSynchronizationManager.bindResource(TX_MODIFIED_REALMS_KEY, modified);
			TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
				@Override
				public void afterCompletion(int status) {
					TransactionSynchronizationManager.unbindResourceIfPossible(TX_MODIFIED_REALMS_KEY);
				}
			});
		}
		modified.add(realmId);
	}

	private static TransactionOperations createReadTx(PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		TransactionTemplate template = new TransactionTemplate(transactionManager);
		template.setReadOnly(true);
		return template;
	}

}
