package com.yigitucun.warden.client.application;

import java.time.Duration;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.binder.cache.CaffeineCacheMetrics;
import org.jspecify.annotations.Nullable;

final class OAuth2ClientCache {

	static final String CACHE_METRIC_BY_ID = "warden.oauth2_client.by_id";
	static final String CACHE_METRIC_BY_CLIENT_ID = "warden.oauth2_client.by_client_id";
	static final String CACHE_METRIC_KNOWN_IDS = "warden.oauth2_client.known_ids";
	static final String CACHE_METRIC_ALLOWED_WEB_ORIGINS = "warden.oauth2_client.allowed_web_origins";

	private static final long CACHE_MAX_SIZE = 2_000;
	private static final long KNOWN_CLIENT_IDS_CACHE_MAX_SIZE = 500;
	private static final Duration CACHE_TTL = Duration.ofMinutes(2);
	private static final String CACHE_NAME = "oauth2-client";

	private final CacheInvalidationService cacheInvalidationService;
	private final AtomicLong cacheVersion = new AtomicLong();
	private final Cache<RealmRecordIdKey, OAuth2Client> clientByIdCache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.recordStats()
			.build();
	private final Cache<RealmClientIdKey, OAuth2Client> clientByClientIdCache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.recordStats()
			.build();
	private final Cache<UUID, Optional<Set<String>>> knownClientIdsByRealmCache = Caffeine.newBuilder()
			.maximumSize(KNOWN_CLIENT_IDS_CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.recordStats()
			.build();
	private final Cache<UUID, Set<String>> allowedWebOriginsByRealmCache = Caffeine.newBuilder()
			.maximumSize(KNOWN_CLIENT_IDS_CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.recordStats()
			.build();

	OAuth2ClientCache(CacheInvalidationService cacheInvalidationService) {
		this(cacheInvalidationService, null);
	}

	OAuth2ClientCache(CacheInvalidationService cacheInvalidationService, @Nullable MeterRegistry meterRegistry) {
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.cacheInvalidationService.register(CACHE_NAME, this::handleRemoteInvalidation);
		if (meterRegistry != null) {
			CaffeineCacheMetrics.monitor(meterRegistry, this.clientByIdCache, CACHE_METRIC_BY_ID);
			CaffeineCacheMetrics.monitor(meterRegistry, this.clientByClientIdCache, CACHE_METRIC_BY_CLIENT_ID);
			CaffeineCacheMetrics.monitor(meterRegistry, this.knownClientIdsByRealmCache, CACHE_METRIC_KNOWN_IDS);
			CaffeineCacheMetrics.monitor(
					meterRegistry, this.allowedWebOriginsByRealmCache, CACHE_METRIC_ALLOWED_WEB_ORIGINS);
		}
	}

	long version() {
		return this.cacheVersion.get();
	}

	OAuth2Client getById(UUID realmId, UUID id) {
		return this.clientByIdCache.getIfPresent(new RealmRecordIdKey(realmId, id));
	}

	OAuth2Client getByClientId(UUID realmId, String clientId) {
		return this.clientByClientIdCache.getIfPresent(new RealmClientIdKey(realmId, clientId));
	}

	void putClientIfVersionMatches(OAuth2Client client, long expectedVersion) {
		if (this.cacheVersion.get() == expectedVersion) {
			this.clientByIdCache.put(new RealmRecordIdKey(client.realmId(), client.id()), client);
			this.clientByClientIdCache.put(new RealmClientIdKey(client.realmId(), client.clientId()), client);
		}
	}

	Set<String> getAllowedWebOrigins(UUID realmId) {
		return this.allowedWebOriginsByRealmCache.getIfPresent(realmId);
	}

	void putAllowedWebOriginsIfVersionMatches(UUID realmId, Set<String> origins, long expectedVersion) {
		if (this.cacheVersion.get() == expectedVersion) {
			this.allowedWebOriginsByRealmCache.put(realmId, origins);
		}
	}

	Optional<Set<String>> getKnownClientIds(UUID realmId) {
		return this.knownClientIdsByRealmCache.getIfPresent(realmId);
	}

	void putKnownClientIdsIfVersionMatches(UUID realmId, Optional<Set<String>> knownIds, long expectedVersion) {
		if (this.cacheVersion.get() == expectedVersion) {
			this.knownClientIdsByRealmCache.put(realmId, knownIds);
		}
	}

	void evict(OAuth2Client client) {
		UUID realmId = client.realmId();
		UUID id = client.id();
		String clientId = client.clientId();
		this.cacheInvalidationService.publish(CACHE_NAME, realmId + "/" + id + "/" + clientId);
		CacheInvalidationService.runAfterCommit(() -> invalidateLocal(realmId, id, clientId));
	}

	void clear() {
		this.cacheVersion.incrementAndGet();
		this.clientByIdCache.invalidateAll();
		this.clientByClientIdCache.invalidateAll();
		this.knownClientIdsByRealmCache.invalidateAll();
		this.allowedWebOriginsByRealmCache.invalidateAll();
	}

	private void handleRemoteInvalidation(String key) {
		if (CacheInvalidationPayload.WILDCARD.equals(key)) {
			clear();
			return;
		}
		int firstSep = key.indexOf('/');
		if (firstSep <= 0) {
			return;
		}
		int secondSep = key.indexOf('/', firstSep + 1);
		if (secondSep <= firstSep + 1 || secondSep >= key.length() - 1) {
			return;
		}
		try {
			UUID realmId = UUID.fromString(key.substring(0, firstSep));
			UUID id = UUID.fromString(key.substring(firstSep + 1, secondSep));
			String clientId = key.substring(secondSep + 1);
			invalidateLocal(realmId, id, clientId);
		}
		catch (IllegalArgumentException ignored) {
		}
	}

	private void invalidateLocal(UUID realmId, UUID id, String clientId) {
		this.cacheVersion.incrementAndGet();
		this.clientByIdCache.invalidate(new RealmRecordIdKey(realmId, id));
		this.clientByClientIdCache.invalidate(new RealmClientIdKey(realmId, clientId));
		this.knownClientIdsByRealmCache.invalidate(realmId);
		this.allowedWebOriginsByRealmCache.invalidate(realmId);
	}

	private record RealmRecordIdKey(UUID realmId, UUID id) {
	}

	private record RealmClientIdKey(UUID realmId, String clientId) {
	}

}
