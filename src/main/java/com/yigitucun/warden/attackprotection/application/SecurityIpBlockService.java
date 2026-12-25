package com.yigitucun.warden.attackprotection.application;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.yigitucun.warden.attackprotection.domain.IpBlockSource;
import com.yigitucun.warden.attackprotection.domain.SecurityIpBlock;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityIpBlockRepository;
import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class SecurityIpBlockService {

	private static final long CACHE_MAX_SIZE = 10_000;
	private static final Duration CACHE_TTL = Duration.ofSeconds(30);

	private final SecurityIpBlockRepository repository;
	private final CacheInvalidationService cacheInvalidationService;
	private final Clock clock;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;
	private final AtomicLong cacheVersion = new AtomicLong();
	private final Cache<String, CachedIpBlock> cache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.build();

	@Autowired
	public SecurityIpBlockService(
			SecurityIpBlockRepository repository,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(repository, cacheInvalidationService, Clock.systemUTC(), transactionManager);
	}

	public SecurityIpBlockService(
			SecurityIpBlockRepository repository,
			CacheInvalidationService cacheInvalidationService,
			Clock clock,
			PlatformTransactionManager transactionManager
	) {
		this.repository = repository;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.clock = clock;
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
		this.cacheInvalidationService.register(
				CacheInvalidationService.CACHE_SECURITY_IP_BLOCKS,
				this::handleRemoteInvalidation
		);
	}

	public Optional<SecurityIpBlock> findActiveBlock(UUID realmId, String ipAddress) {
		String normalizedIp = normalizeIp(ipAddress);
		if (realmId == null || normalizedIp == null) {
			return Optional.empty();
		}
		Instant now = Instant.now(this.clock);
		if (CacheInvalidationService.isInWriteTransaction()) {
			return this.repository.findActiveByRealmIdAndIp(realmId, normalizedIp, now);
		}
		String key = cacheKey(realmId, normalizedIp);
		CachedIpBlock cached = this.cache.getIfPresent(key);
		if (cached != null) {
			SecurityIpBlock block = cached.block();
			if (block != null && !block.isActive(now)) {
				this.cache.invalidate(key);
				return Optional.empty();
			}
			return Optional.ofNullable(block);
		}
		long version = this.cacheVersion.get();
		Optional<SecurityIpBlock> loaded = this.readTx.execute(
				status -> this.repository.findActiveByRealmIdAndIp(realmId, normalizedIp, now));
		if (this.cacheVersion.get() == version) {
			this.cache.put(key, new CachedIpBlock(loaded.orElse(null)));
		}
		return loaded;
	}

	public SecurityIpBlock upsertAutoBlock(
			UUID realmId,
			String ipAddress,
			String reason,
			String alertType,
			int durationSeconds
	) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		String normalizedIp = normalizeIp(ipAddress);
		if (normalizedIp == null) {
			throw new IllegalArgumentException("IP address must not be blank");
		}
		Instant now = Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
		Instant expiresAt = now.plusSeconds(Math.max(1, durationSeconds));
		SecurityIpBlock toSave = new SecurityIpBlock(
				null,
				realmId,
				normalizedIp,
				reason,
				alertType,
				IpBlockSource.AUTO,
				expiresAt,
				"system",
				now
		);
		SecurityIpBlock saved = this.writeTx.execute(status -> {
			SecurityIpBlock result = this.repository.upsert(toSave);
			evict(realmId, normalizedIp);
			return result;
		});
		return saved;
	}

	public void clearCache() {
		this.cacheVersion.incrementAndGet();
		this.cache.invalidateAll();
	}

	private void evict(UUID realmId, String normalizedIp) {
		String key = cacheKey(realmId, normalizedIp);
		this.cacheInvalidationService.publish(CacheInvalidationService.CACHE_SECURITY_IP_BLOCKS, key);
		CacheInvalidationService.runAfterCommit(() -> {
			this.cacheVersion.incrementAndGet();
			this.cache.invalidate(key);
		});
	}

	private void handleRemoteInvalidation(String key) {
		if (CacheInvalidationPayload.WILDCARD.equals(key)) {
			clearCache();
			return;
		}
		this.cacheVersion.incrementAndGet();
		this.cache.invalidate(key);
	}

	private static String cacheKey(UUID realmId, String normalizedIp) {
		return realmId + "/" + normalizedIp;
	}

	private static String normalizeIp(String ipAddress) {
		if (ipAddress == null) {
			return null;
		}
		String trimmed = ipAddress.trim();
		if (trimmed.isEmpty()) {
			return null;
		}
		return trimmed.length() <= 64 ? trimmed : trimmed.substring(0, 64);
	}

	private static TransactionOperations createReadTx(PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		TransactionTemplate template = new TransactionTemplate(transactionManager);
		template.setReadOnly(true);
		return template;
	}

	private static TransactionOperations createWriteTx(PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		return new TransactionTemplate(transactionManager);
	}

	private record CachedIpBlock(SecurityIpBlock block) {
	}

}
