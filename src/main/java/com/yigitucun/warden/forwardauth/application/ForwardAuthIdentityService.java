package com.yigitucun.warden.forwardauth.application;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Short-lived bounded cache for Forward-Auth identity summaries (user status, email, effective
 * roles, and groups). Session revocation is always checked upstream on every request by
 * {@code UserSessionRevocationFilter} and is never cached here.
 */
@Service
public class ForwardAuthIdentityService {

	public static final String REDIRECT_PARAM = "rd";

	private static final long CACHE_MAX_SIZE = 10_000;
	private static final Duration CACHE_TTL = Duration.ofSeconds(20);

	private final UserService userService;
	private final GroupService groupService;
	private final CacheInvalidationService cacheInvalidationService;
	private final TransactionOperations readTx;
	private final AtomicLong cacheVersion = new AtomicLong();
	private final Cache<RealmUserKey, Optional<ForwardAuthUserSnapshot>> cache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.build();

	@Autowired
	public ForwardAuthIdentityService(
			UserService userService,
			GroupService groupService,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this.userService = userService;
		this.groupService = groupService;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.readTx = createReadTx(transactionManager);
		this.cacheInvalidationService.register(
				CacheInvalidationService.CACHE_FORWARD_AUTH_USER,
				this::handleInvalidation
		);
	}

	public Optional<ForwardAuthUserSnapshot> resolveActiveUser(UUID realmId, UUID userId) {
		if (realmId == null || userId == null) {
			return Optional.empty();
		}
		if (CacheInvalidationService.isInWriteTransaction()) {
			return loadActiveUser(realmId, userId);
		}
		RealmUserKey key = new RealmUserKey(realmId, userId);
		Optional<ForwardAuthUserSnapshot> cached = this.cache.getIfPresent(key);
		if (cached != null) {
			return cached;
		}
		long version = this.cacheVersion.get();
		Optional<ForwardAuthUserSnapshot> loaded = this.readTx.execute(status -> loadActiveUser(realmId, userId));
		Optional<ForwardAuthUserSnapshot> resolved = loaded != null ? loaded : Optional.empty();
		if (this.cacheVersion.get() == version) {
			this.cache.put(key, resolved);
		}
		return resolved;
	}

	public void clearCache() {
		this.cacheVersion.incrementAndGet();
		this.cache.invalidateAll();
	}

	private Optional<ForwardAuthUserSnapshot> loadActiveUser(UUID realmId, UUID userId) {
		User user = this.userService.findById(realmId, userId)
				.filter(User::enabled)
				.orElse(null);
		if (user == null) {
			return Optional.empty();
		}
		List<String> effectiveRoles = new ArrayList<>(
				this.groupService.findEffectiveRoleNamesByUser(realmId, user.id()));
		Collections.sort(effectiveRoles);
		List<String> groups = new ArrayList<>(
				this.groupService.findGroupNamesByUser(realmId, user.id()));
		Collections.sort(groups);
		return Optional.of(new ForwardAuthUserSnapshot(
				user.id(),
				user.username(),
				user.email(),
				List.copyOf(effectiveRoles),
				List.copyOf(groups)
		));
	}

	private void handleInvalidation(String key) {
		if (CacheInvalidationPayload.WILDCARD.equals(key)) {
			clearCache();
			return;
		}
		int sep = key.indexOf('/');
		if (sep > 0 && sep < key.length() - 1) {
			try {
				UUID realmId = UUID.fromString(key.substring(0, sep));
				UUID userId = UUID.fromString(key.substring(sep + 1));
				this.cacheVersion.incrementAndGet();
				this.cache.invalidate(new RealmUserKey(realmId, userId));
			}
			catch (IllegalArgumentException ignored) {
			}
			return;
		}
		try {
			UUID realmId = UUID.fromString(key);
			this.cacheVersion.incrementAndGet();
			this.cache.asMap().keySet().removeIf(entry -> realmId.equals(entry.realmId()));
		}
		catch (IllegalArgumentException ignored) {
		}
	}

	private static TransactionOperations createReadTx(PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		TransactionTemplate template = new TransactionTemplate(transactionManager);
		template.setReadOnly(true);
		return template;
	}

	private record RealmUserKey(UUID realmId, UUID userId) {
	}

	public record ForwardAuthUserSnapshot(
			UUID userId,
			String username,
			String email,
			List<String> effectiveRoles,
			List<String> groups
	) {
	}

}
