package com.yigitucun.warden.client.application;

import java.net.URI;
import java.util.Locale;

/**
 * Detects OAuth2 redirect URIs whose ownership cannot be strongly verified by domain TLS
 * (loopback hosts, mDNS {@code *.local}, and custom native application URI schemes).
 */
public final class NonVerifiableCallbackUriDetector {

	private NonVerifiableCallbackUriDetector() {
	}

	public static boolean isNonVerifiable(String rawUri) {
		if (rawUri == null || rawUri.isBlank()) {
			return false;
		}
		URI uri;
		try {
			uri = URI.create(rawUri.trim());
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
		String scheme = uri.getScheme();
		if (scheme == null || scheme.isBlank()) {
			return false;
		}
		String lowerScheme = scheme.toLowerCase(Locale.ROOT);
		if (!"http".equals(lowerScheme) && !"https".equals(lowerScheme)) {
			return true;
		}
		String host = uri.getHost();
		if (host == null || host.isBlank()) {
			return true;
		}
		String lowerHost = host.toLowerCase(Locale.ROOT);
		if (lowerHost.startsWith("[") && lowerHost.endsWith("]") && lowerHost.length() > 2) {
			lowerHost = lowerHost.substring(1, lowerHost.length() - 1);
		}
		if ("localhost".equals(lowerHost)
				|| lowerHost.endsWith(".localhost")
				|| "127.0.0.1".equals(lowerHost)
				|| "::1".equals(lowerHost)
				|| lowerHost.endsWith(".local")) {
			return true;
		}
		return isIpv4Loopback(lowerHost);
	}

	public static boolean isConfirmationRequired(
			boolean realmDefault,
			Boolean clientOverride,
			String redirectUri
	) {
		boolean policyEnabled = clientOverride != null ? clientOverride : realmDefault;
		return policyEnabled && isNonVerifiable(redirectUri);
	}

	private static boolean isIpv4Loopback(String host) {
		if (!host.startsWith("127.")) {
			return false;
		}
		String[] parts = host.split("\\.");
		if (parts.length != 4) {
			return false;
		}
		for (String part : parts) {
			try {
				int octet = Integer.parseInt(part);
				if (octet < 0 || octet > 255) {
					return false;
				}
			}
			catch (NumberFormatException ex) {
				return false;
			}
		}
		return true;
	}

}
