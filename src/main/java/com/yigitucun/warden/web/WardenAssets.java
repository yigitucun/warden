package com.yigitucun.warden.web;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

import org.springframework.core.io.ClassPathResource;

/**
 * Computes deterministic, content-hashed cache-busting query parameters ({@code ?v=<hash>})
 * for static assets served from {@code classpath:/static}.
 *
 * <p>Resolves explicit classpath paths without runtime classpath scanning so it remains
 * fully compatible with GraalVM Native Image and strict CSP ({@code 'self'}).
 */
public final class WardenAssets {

	private static final int HASH_BYTES = 5;
	private static final String FALLBACK_VERSION = resolveFallbackVersion();
	private static final ConcurrentMap<String, String> VERSIONED_URLS = new ConcurrentHashMap<>();

	private WardenAssets() {
	}

	public static String url(String assetPath) {
		if (assetPath == null || assetPath.isBlank()) {
			return "";
		}
		if (!assetPath.startsWith("/") || assetPath.indexOf('?') >= 0) {
			return assetPath;
		}
		return VERSIONED_URLS.computeIfAbsent(assetPath, WardenAssets::resolveVersionedUrl);
	}

	static void clearCacheForTesting() {
		VERSIONED_URLS.clear();
	}

	private static String resolveVersionedUrl(String assetPath) {
		ClassPathResource resource = new ClassPathResource("static" + assetPath);
		if (!resource.exists()) {
			return assetPath + "?v=" + FALLBACK_VERSION;
		}
		try (InputStream in = resource.getInputStream()) {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			byte[] buffer = new byte[4096];
			int read;
			while ((read = in.read(buffer)) != -1) {
				digest.update(buffer, 0, read);
			}
			String hash = HexFormat.of().formatHex(digest.digest(), 0, HASH_BYTES);
			return assetPath + "?v=" + hash;
		}
		catch (IOException | NoSuchAlgorithmException ex) {
			return assetPath + "?v=" + FALLBACK_VERSION;
		}
	}

	private static String resolveFallbackVersion() {
		Package pkg = WardenAssets.class.getPackage();
		String implVersion = pkg != null ? pkg.getImplementationVersion() : null;
		if (implVersion != null && !implVersion.isBlank()) {
			return implVersion.replaceAll("[^a-zA-Z0-9._-]", "");
		}
		return "dev";
	}

}
