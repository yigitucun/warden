package com.yigitucun.warden.web;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

/**
 * Validated, normalized canonical public base URL for Warden (configured via {@code WARDEN_PUBLIC_URL}).
 *
 * <p>Used whenever Warden generates external absolute links (such as password reset and email
 * verification URLs in transactional emails) so links never trust caller-controlled {@code Host}
 * or {@code X-Forwarded-Host} headers.
 */
@Component
public class WardenPublicUrl {

	public static final String DEFAULT_PUBLIC_URL = "http://localhost:8080";

	private static final Logger log = LoggerFactory.getLogger(WardenPublicUrl.class);
	private static final Profiles NON_PROD_PROFILES = Profiles.of("dev", "test");

	private final String baseUrl;

	@Autowired
	public WardenPublicUrl(
			@Value("${warden.public-url:" + DEFAULT_PUBLIC_URL + "}") String rawPublicUrl,
			Environment environment
	) {
		this.baseUrl = parseAndNormalize(rawPublicUrl);
		if (environment != null
				&& !environment.acceptsProfiles(NON_PROD_PROFILES)
				&& DEFAULT_PUBLIC_URL.equalsIgnoreCase(this.baseUrl)) {
			log.warn("Property 'warden.public-url' (WARDEN_PUBLIC_URL) is using default '{}'; "
					+ "configure your public HTTPS URL in production for outbound email links", DEFAULT_PUBLIC_URL);
		}
	}

	public WardenPublicUrl(String rawPublicUrl) {
		this(rawPublicUrl, null);
	}

	public String baseUrl() {
		return this.baseUrl;
	}

	static String parseAndNormalize(String rawPublicUrl) {
		if (rawPublicUrl == null || rawPublicUrl.isBlank()) {
			throw new IllegalStateException(
					"Property 'warden.public-url' (WARDEN_PUBLIC_URL) must not be blank");
		}
		String trimmed = rawPublicUrl.trim();
		URI uri;
		try {
			uri = new URI(trimmed);
		}
		catch (URISyntaxException ex) {
			throw new IllegalStateException(
					"Property 'warden.public-url' (WARDEN_PUBLIC_URL) must be a valid http(s) URL: " + ex.getMessage(),
					ex);
		}

		String scheme = uri.getScheme();
		if (scheme == null || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
			throw new IllegalStateException(
					"Property 'warden.public-url' (WARDEN_PUBLIC_URL) must use http:// or https:// scheme");
		}
		if (uri.getHost() == null || uri.getHost().isBlank()) {
			throw new IllegalStateException(
					"Property 'warden.public-url' (WARDEN_PUBLIC_URL) must include a valid host");
		}
		if (uri.getRawUserInfo() != null) {
			throw new IllegalStateException(
					"Property 'warden.public-url' (WARDEN_PUBLIC_URL) must not contain userinfo");
		}
		if (uri.getRawQuery() != null || uri.getRawFragment() != null) {
			throw new IllegalStateException(
					"Property 'warden.public-url' (WARDEN_PUBLIC_URL) must not contain query parameters or fragments");
		}

		String normalizedScheme = scheme.toLowerCase(Locale.ROOT);
		String normalizedHost = uri.getHost().toLowerCase(Locale.ROOT);
		int port = uri.getPort();
		boolean omitPort = port < 0
				|| ("http".equals(normalizedScheme) && port == 80)
				|| ("https".equals(normalizedScheme) && port == 443);

		String rawPath = uri.getRawPath();
		String normalizedPath = stripTrailingSlashes(rawPath);

		StringBuilder sb = new StringBuilder();
		sb.append(normalizedScheme).append("://").append(normalizedHost);
		if (!omitPort) {
			sb.append(':').append(port);
		}
		sb.append(normalizedPath);
		return sb.toString();
	}

	private static String stripTrailingSlashes(String path) {
		if (path == null || path.isEmpty()) {
			return "";
		}
		int end = path.length();
		while (end > 0 && path.charAt(end - 1) == '/') {
			end--;
		}
		return path.substring(0, end);
	}

}
