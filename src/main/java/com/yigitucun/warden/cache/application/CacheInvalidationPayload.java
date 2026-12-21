package com.yigitucun.warden.cache.application;

import java.nio.charset.StandardCharsets;
import java.util.Optional;
import java.util.regex.Pattern;

public record CacheInvalidationPayload(String cacheName, String key) {

	public static final String WILDCARD = "*";
	public static final int MAX_PAYLOAD_BYTES = 512;

	private static final Pattern CACHE_NAME_PATTERN = Pattern.compile("^[a-z0-9][a-z0-9_-]{0,63}$");

	public static String format(String cacheName, String key) {
		if (!isValidCacheName(cacheName)) {
			throw new IllegalArgumentException("Invalid cache name: " + cacheName);
		}
		if (!isValidKey(key)) {
			throw new IllegalArgumentException("Invalid cache invalidation key");
		}
		String payload = cacheName + ":" + key;
		if (payload.getBytes(StandardCharsets.UTF_8).length > MAX_PAYLOAD_BYTES) {
			throw new IllegalArgumentException("Cache invalidation payload exceeds " + MAX_PAYLOAD_BYTES + " bytes");
		}
		return payload;
	}

	public static Optional<CacheInvalidationPayload> parse(String rawPayload) {
		if (rawPayload == null || rawPayload.isEmpty()) {
			return Optional.empty();
		}
		if (rawPayload.getBytes(StandardCharsets.UTF_8).length > MAX_PAYLOAD_BYTES) {
			return Optional.empty();
		}
		int separatorIndex = rawPayload.indexOf(':');
		if (separatorIndex <= 0 || separatorIndex >= rawPayload.length() - 1) {
			return Optional.empty();
		}
		String cacheName = rawPayload.substring(0, separatorIndex);
		String key = rawPayload.substring(separatorIndex + 1);
		if (!isValidCacheName(cacheName) || !isValidKey(key)) {
			return Optional.empty();
		}
		return Optional.of(new CacheInvalidationPayload(cacheName, key));
	}

	public boolean isWildcard() {
		return WILDCARD.equals(this.key);
	}

	private static boolean isValidCacheName(String cacheName) {
		return cacheName != null && CACHE_NAME_PATTERN.matcher(cacheName).matches();
	}

	private static boolean isValidKey(String key) {
		if (key == null || key.isEmpty()) {
			return false;
		}
		for (int i = 0; i < key.length(); i++) {
			char ch = key.charAt(i);
			if (ch <= 0x20 || ch == 0x7F) {
				return false;
			}
		}
		return true;
	}

}
