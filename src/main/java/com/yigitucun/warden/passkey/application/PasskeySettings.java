package com.yigitucun.warden.passkey.application;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

import com.webauthn4j.data.client.Origin;
import com.yigitucun.warden.web.WardenPublicUrl;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Validated WebAuthn Relying Party configuration derived from {@link WardenPublicUrl}
 * with optional {@code WARDEN_WEBAUTHN_RP_ID} and {@code WARDEN_WEBAUTHN_ALLOWED_ORIGINS} overrides.
 *
 * <p>Never trusts incoming {@code Host} or {@code X-Forwarded-Host} headers.
 */
@Component
public class PasskeySettings {

	private static final Pattern VALID_RP_ID_PATTERN = Pattern.compile(
			"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$");
	private static final Pattern IPV4_PATTERN = Pattern.compile(
			"^\\d{1,3}(?:\\.\\d{1,3}){3}$");

	private final String rpId;
	private final Set<String> allowedOriginStrings;
	private final Set<Origin> allowedOrigins;

	@Autowired
	public PasskeySettings(
			WardenPublicUrl publicUrl,
			@Value("${warden.webauthn.rp-id:}") String rpIdOverride,
			@Value("${warden.webauthn.allowed-origins:}") String allowedOriginsOverride
	) {
		Objects.requireNonNull(publicUrl, "publicUrl must not be null");
		URI baseUri = URI.create(publicUrl.baseUrl());
		String derivedOrigin = formatOrigin(baseUri);
		String derivedHost = baseUri.getHost().toLowerCase(Locale.ROOT);

		Set<String> parsedOrigins = parseAllowedOrigins(allowedOriginsOverride, derivedOrigin);
		String resolvedRpId = resolveRpId(rpIdOverride, derivedHost);

		for (String originStr : parsedOrigins) {
			String originHost = URI.create(originStr).getHost().toLowerCase(Locale.ROOT);
			if (!isValidRpIdForHost(resolvedRpId, originHost)) {
				throw new IllegalStateException(
						"WebAuthn RP ID '" + resolvedRpId
								+ "' is not valid for allowed origin '" + originStr
								+ "' (RP ID must equal the origin host or be a valid registrable domain suffix)");
			}
		}

		Set<Origin> originObjects = new LinkedHashSet<>(parsedOrigins.size());
		for (String originStr : parsedOrigins) {
			originObjects.add(new Origin(originStr));
		}

		this.rpId = resolvedRpId;
		this.allowedOriginStrings = Collections.unmodifiableSet(parsedOrigins);
		this.allowedOrigins = Collections.unmodifiableSet(originObjects);
	}

	public PasskeySettings(WardenPublicUrl publicUrl) {
		this(publicUrl, "", "");
	}

	public String rpId() {
		return this.rpId;
	}

	public Set<Origin> allowedOrigins() {
		return this.allowedOrigins;
	}

	public Set<String> allowedOriginStrings() {
		return this.allowedOriginStrings;
	}

	public boolean isAllowedOrigin(String candidateOrigin) {
		if (candidateOrigin == null || candidateOrigin.isBlank()) {
			return false;
		}
		try {
			String normalized = normalizeStrictOrigin(candidateOrigin);
			return this.allowedOriginStrings.contains(normalized);
		}
		catch (IllegalStateException ex) {
			return false;
		}
	}

	private static Set<String> parseAllowedOrigins(String rawOverride, String derivedOrigin) {
		if (rawOverride == null || rawOverride.isBlank()) {
			Set<String> single = new LinkedHashSet<>(1);
			single.add(derivedOrigin);
			return single;
		}
		String[] parts = rawOverride.split(",", -1);
		Set<String> origins = new LinkedHashSet<>();
		for (String part : parts) {
			String trimmed = part.trim();
			if (trimmed.isEmpty()) {
				throw new IllegalStateException(
						"Property 'warden.webauthn.allowed-origins' (WARDEN_WEBAUTHN_ALLOWED_ORIGINS) must not contain blank entries");
			}
			origins.add(normalizeStrictOrigin(trimmed));
		}
		if (origins.isEmpty()) {
			throw new IllegalStateException(
					"Property 'warden.webauthn.allowed-origins' (WARDEN_WEBAUTHN_ALLOWED_ORIGINS) must specify at least one origin");
		}
		return origins;
	}

	private static String normalizeStrictOrigin(String rawOrigin) {
		URI uri;
		try {
			uri = new URI(rawOrigin.trim());
		}
		catch (URISyntaxException ex) {
			throw new IllegalStateException(
					"Invalid WebAuthn allowed origin '" + rawOrigin + "': " + ex.getMessage(), ex);
		}
		String scheme = uri.getScheme();
		if (scheme == null || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
			throw new IllegalStateException(
					"WebAuthn allowed origin '" + rawOrigin + "' must use http:// or https:// scheme");
		}
		if (uri.getHost() == null || uri.getHost().isBlank()) {
			throw new IllegalStateException(
					"WebAuthn allowed origin '" + rawOrigin + "' must include a valid host");
		}
		if (uri.getRawUserInfo() != null) {
			throw new IllegalStateException(
					"WebAuthn allowed origin '" + rawOrigin + "' must not contain userinfo");
		}
		if (uri.getRawPath() != null && !uri.getRawPath().isEmpty()) {
			throw new IllegalStateException(
					"WebAuthn allowed origin '" + rawOrigin + "' must not contain a path (expected exact scheme://host[:port])");
		}
		if (uri.getRawQuery() != null || uri.getRawFragment() != null) {
			throw new IllegalStateException(
					"WebAuthn allowed origin '" + rawOrigin + "' must not contain query or fragment");
		}
		return formatOrigin(uri);
	}

	private static String formatOrigin(URI uri) {
		String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
		String host = uri.getHost().toLowerCase(Locale.ROOT);
		int port = uri.getPort();
		boolean omitPort = port < 0
				|| ("http".equals(scheme) && port == 80)
				|| ("https".equals(scheme) && port == 443);
		return omitPort ? scheme + "://" + host : scheme + "://" + host + ":" + port;
	}

	private static String resolveRpId(String rawOverride, String derivedHost) {
		if (rawOverride == null || rawOverride.isBlank()) {
			return derivedHost;
		}
		String normalized = rawOverride.trim().toLowerCase(Locale.ROOT);
		if (!VALID_RP_ID_PATTERN.matcher(normalized).matches()) {
			throw new IllegalStateException(
					"Property 'warden.webauthn.rp-id' (WARDEN_WEBAUTHN_RP_ID) must be a valid domain host: '"
							+ rawOverride + "'");
		}
		return normalized;
	}

	static boolean isValidRpIdForHost(String rpId, String originHost) {
		if (rpId.equals(originHost)) {
			return true;
		}
		// IP addresses cannot use a suffix RP ID
		if (isIpAddress(originHost) || isIpAddress(rpId)) {
			return false;
		}
		// Registrable domain suffix must have at least two labels (e.g. example.com, not com)
		if (!rpId.contains(".")) {
			return false;
		}
		return originHost.endsWith("." + rpId);
	}

	private static boolean isIpAddress(String host) {
		return host.startsWith("[") || host.contains(":") || IPV4_PATTERN.matcher(host).matches();
	}

}
