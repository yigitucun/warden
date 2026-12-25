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
import com.yigitucun.warden.attackprotection.domain.IpAllowListMatcher;
import com.yigitucun.warden.attackprotection.domain.IpBlockSource;
import com.yigitucun.warden.attackprotection.domain.SecurityIpBlock;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityIpBlockRepository;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class SecurityIpBlockService {

	public static final int DEFAULT_PAGE_SIZE = 25;
	private static final int MAX_PAGE_SIZE = 100;
	private static final int MAX_REASON_LENGTH = 500;
	private static final long CACHE_MAX_SIZE = 10_000;
	private static final Duration CACHE_TTL = Duration.ofSeconds(30);

	private final SecurityIpBlockRepository repository;
	private final CacheInvalidationService cacheInvalidationService;
	private final AuditLogService auditLogService;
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
			AuditLogService auditLogService,
			PlatformTransactionManager transactionManager
	) {
		this(repository, cacheInvalidationService, auditLogService, Clock.systemUTC(), transactionManager);
	}

	public SecurityIpBlockService(
			SecurityIpBlockRepository repository,
			CacheInvalidationService cacheInvalidationService,
			Clock clock,
			PlatformTransactionManager transactionManager
	) {
		this(repository, cacheInvalidationService, null, clock, transactionManager);
	}

	public SecurityIpBlockService(
			SecurityIpBlockRepository repository,
			CacheInvalidationService cacheInvalidationService,
			AuditLogService auditLogService,
			Clock clock,
			PlatformTransactionManager transactionManager
	) {
		this.repository = repository;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.auditLogService = auditLogService;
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

	public SecurityIpBlockPage findPageByRealm(
			UUID realmId,
			String searchQuery,
			IpBlockSource source,
			boolean activeOnly,
			int page,
			int pageSize
	) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		Instant now = Instant.now(this.clock);
		String normalizedQuery = searchQuery != null && !searchQuery.isBlank() ? searchQuery.trim() : null;
		return this.readTx.execute(status -> {
			long totalItems = this.repository.countByRealm(realmId, normalizedQuery, source, activeOnly, now);
			int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
			int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
			var items = totalItems == 0
					? java.util.List.<SecurityIpBlock>of()
					: this.repository.findPageByRealm(
							realmId, normalizedQuery, source, activeOnly, now, safeSize, effectivePage * safeSize);
			return new SecurityIpBlockPage(items, effectivePage, safeSize, totalItems, totalPages);
		});
	}

	public long countActiveByRealm(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		Instant now = Instant.now(this.clock);
		return this.readTx.execute(status -> this.repository.countActiveByRealm(realmId, now));
	}

	public SecurityIpBlock createManualBlock(
			UUID realmId,
			String ipAddress,
			String reason,
			Instant expiresAt,
			String actorUsername
	) {
		return createManualBlock(realmId, ipAddress, reason, expiresAt, SecurityActor.ofUsername(actorUsername));
	}

	public SecurityIpBlock createManualBlock(
			UUID realmId,
			String ipAddress,
			String reason,
			Instant expiresAt,
			SecurityActor actor
	) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		String canonicalIp = IpAllowListMatcher.parseSingleIpLiteral(ipAddress);
		if (canonicalIp == null) {
			throw new IllegalArgumentException("Enter a valid single IPv4 or IPv6 address (CIDR ranges and hostnames are not allowed)");
		}
		Instant now = Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
		Instant normalizedExpiry = expiresAt != null ? expiresAt.truncatedTo(ChronoUnit.MICROS) : null;
		if (normalizedExpiry != null && !normalizedExpiry.isAfter(now)) {
			throw new IllegalArgumentException("Expiration timestamp must be in the future");
		}
		String normalizedReason = normalizeReason(reason);
		SecurityActor effectiveActor = actor != null ? actor : SecurityActor.ofUsername("system");
		String createdBy = effectiveActor.displayName();

		SecurityIpBlock toSave = new SecurityIpBlock(
				null,
				realmId,
				canonicalIp,
				normalizedReason,
				"MANUAL",
				IpBlockSource.MANUAL,
				normalizedExpiry,
				createdBy,
				now
		);

		return this.writeTx.execute(status -> {
			SecurityIpBlock saved = this.repository.upsertManual(toSave);
			evict(realmId, canonicalIp);
			if (this.auditLogService != null) {
				String details = "source=MANUAL, expiresAt=" + (normalizedExpiry != null ? normalizedExpiry : "PERMANENT")
						+ (normalizedReason != null ? ", reason=" + normalizedReason : "");
				this.auditLogService.record(
						realmId,
						effectiveActor.userId(),
						effectiveActor.username(),
						AuditAction.IP_BLOCK_CREATED,
						"IP_BLOCK",
						canonicalIp,
						effectiveActor.ipAddress(),
						effectiveActor.userAgent(),
						details
				);
			}
			return saved;
		});
	}

	public Optional<SecurityIpBlock> removeBlock(UUID realmId, UUID blockId, String actorUsername) {
		return removeBlock(realmId, blockId, SecurityActor.ofUsername(actorUsername));
	}

	public Optional<SecurityIpBlock> removeBlock(UUID realmId, UUID blockId, SecurityActor actor) {
		if (realmId == null || blockId == null) {
			return Optional.empty();
		}
		SecurityActor effectiveActor = actor != null ? actor : SecurityActor.ofUsername("system");
		return this.writeTx.execute(status -> {
			Optional<SecurityIpBlock> existingOpt = this.repository.findByRealmIdAndId(realmId, blockId);
			if (existingOpt.isEmpty()) {
				return Optional.empty();
			}
			SecurityIpBlock existing = existingOpt.get();
			this.repository.deleteByRealmIdAndId(realmId, blockId);
			evict(realmId, existing.ipAddress());
			if (this.auditLogService != null) {
				String details = "source=" + existing.source().name()
						+ (existing.reason() != null ? ", reason=" + existing.reason() : "");
				this.auditLogService.record(
						realmId,
						effectiveActor.userId(),
						effectiveActor.username(),
						AuditAction.IP_BLOCK_REMOVED,
						"IP_BLOCK",
						existing.ipAddress(),
						effectiveActor.ipAddress(),
						effectiveActor.userAgent(),
						details
				);
			}
			return Optional.of(existing);
		});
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
		String canonical = IpAllowListMatcher.parseSingleIpLiteral(ipAddress);
		if (canonical != null) {
			return canonical;
		}
		String trimmed = ipAddress.trim();
		if (trimmed.isEmpty()) {
			return null;
		}
		return trimmed.length() <= 64 ? trimmed : trimmed.substring(0, 64);
	}

	private static String normalizeReason(String reason) {
		if (reason == null) {
			return null;
		}
		String trimmed = reason.trim();
		if (trimmed.isEmpty()) {
			return null;
		}
		return trimmed.length() <= MAX_REASON_LENGTH ? trimmed : trimmed.substring(0, MAX_REASON_LENGTH);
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
