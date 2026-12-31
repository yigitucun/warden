package com.yigitucun.warden.cache.application;

import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.RowCallbackHandler;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

public class CacheInvalidationService {

	public static final String CHANNEL_NAME = "warden_cache_invalidation";
	public static final String CACHE_JWK = "jwk";
	public static final String CACHE_REALM_SMTP = "realm-smtp";
	public static final String CACHE_IDP = "idp";
	public static final String CACHE_FORWARD_AUTH_USER = "forward-auth-user";
	public static final String CACHE_REALM_WEBHOOK = "realm-webhook";
	public static final String CACHE_ATTACK_PROTECTION_SETTINGS = "attack-protection-settings";
	public static final String CACHE_SECURITY_IP_BLOCKS = "security-ip-blocks";
	public static final String CACHE_EMAIL_TEMPLATES = "email-templates";
	public static final String CACHE_SUPER_ADMIN = "super-admin";

	private static final Logger log = LoggerFactory.getLogger(CacheInvalidationService.class);
	private static final CacheInvalidationService NOOP = new CacheInvalidationService(null, false);

	private final JdbcClient jdbcClient;
	private final boolean enabled;
	private final Map<String, Consumer<String>> handlers = new ConcurrentHashMap<>();

	public CacheInvalidationService(JdbcClient jdbcClient, boolean enabled) {
		if (enabled && jdbcClient == null) {
			throw new IllegalArgumentException("JdbcClient is required when PG cache invalidation is enabled");
		}
		this.jdbcClient = jdbcClient;
		this.enabled = enabled;
	}

	public static CacheInvalidationService noop() {
		return NOOP;
	}

	public boolean isEnabled() {
		return this.enabled;
	}

	public void register(String cacheName, Consumer<String> evictionHandler) {
		Objects.requireNonNull(evictionHandler, "evictionHandler must not be null");
		CacheInvalidationPayload.format(cacheName, CacheInvalidationPayload.WILDCARD);
		this.handlers.put(cacheName, evictionHandler);
	}

	public void publish(String cacheName, String key) {
		if (!this.enabled) {
			return;
		}
		String payload = CacheInvalidationPayload.format(cacheName, key);
		this.jdbcClient.sql("SELECT pg_notify(:channel, :payload)")
				.param("channel", CHANNEL_NAME)
				.param("payload", payload)
				.query((RowCallbackHandler) rs -> {
				});
	}

	public void publishAll(String cacheName) {
		publish(cacheName, CacheInvalidationPayload.WILDCARD);
	}

	public void publishAndInvalidateLocal(String cacheName, String key) {
		publish(cacheName, key);
		runAfterCommit(() -> {
			Consumer<String> handler = this.handlers.get(cacheName);
			if (handler != null) {
				try {
					handler.accept(key);
				}
				catch (RuntimeException ex) {
					log.warn("Local cache invalidation handler for '{}' failed: {}", cacheName, ex.getMessage());
				}
			}
		});
	}

	public void dispatch(String rawPayload) {
		Optional<CacheInvalidationPayload> parsed = CacheInvalidationPayload.parse(rawPayload);
		if (parsed.isEmpty()) {
			log.debug("Ignoring malformed cache invalidation payload");
			return;
		}
		CacheInvalidationPayload payload = parsed.get();
		Consumer<String> handler = this.handlers.get(payload.cacheName());
		if (handler == null) {
			log.debug("Ignoring cache invalidation for unregistered cache '{}'", payload.cacheName());
			return;
		}
		try {
			handler.accept(payload.key());
		}
		catch (RuntimeException ex) {
			log.warn("Cache invalidation handler for '{}' failed: {}", payload.cacheName(), ex.getMessage());
		}
	}

	public void invalidateAllLocal() {
		for (Map.Entry<String, Consumer<String>> entry : this.handlers.entrySet()) {
			try {
				entry.getValue().accept(CacheInvalidationPayload.WILDCARD);
			}
			catch (RuntimeException ex) {
				log.warn("Local cache invalidation for '{}' failed: {}", entry.getKey(), ex.getMessage());
			}
		}
	}

	public static void runAfterCommit(Runnable action) {
		Objects.requireNonNull(action, "action must not be null");
		if (TransactionSynchronizationManager.isSynchronizationActive()
				&& TransactionSynchronizationManager.isActualTransactionActive()) {
			TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
				@Override
				public void afterCommit() {
					action.run();
				}
			});
		}
		else {
			action.run();
		}
	}

	public static boolean isInWriteTransaction() {
		return TransactionSynchronizationManager.isActualTransactionActive()
				&& !TransactionSynchronizationManager.isCurrentTransactionReadOnly();
	}

}
