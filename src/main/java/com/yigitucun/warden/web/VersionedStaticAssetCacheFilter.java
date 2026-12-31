package com.yigitucun.warden.web;

import java.io.IOException;
import java.util.List;
import java.util.Locale;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Adds {@code immutable} to {@code Cache-Control} for content-hashed static assets
 * served under {@code /css/}, {@code /js/}, {@code /fonts/}, and {@code /images/}
 * when a non-blank {@code ?v=} query parameter is present and dev {@code no-cache}
 * mode is not enabled.
 *
 * <p>Dynamic endpoints such as {@code /realms/{realm}/branding.css} are unaffected.
 */
@Component
public class VersionedStaticAssetCacheFilter extends OncePerRequestFilter {

	static final String IMMUTABLE_CACHE_CONTROL = "public, max-age=31536000, immutable";
	private static final List<String> STATIC_PREFIXES = List.of("/css/", "/js/", "/fonts/", "/images/");

	private final boolean noCache;

	public VersionedStaticAssetCacheFilter(
			@Value("${spring.web.resources.cache.cachecontrol.no-cache:false}") boolean noCache
	) {
		this.noCache = noCache;
	}

	@Override
	protected void doFilterInternal(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain filterChain
	) throws ServletException, IOException {
		if (!shouldApplyImmutable(request)) {
			filterChain.doFilter(request, response);
			return;
		}
		filterChain.doFilter(request, new ImmutableCacheControlResponseWrapper(response));
	}

	private boolean shouldApplyImmutable(HttpServletRequest request) {
		if (this.noCache) {
			return false;
		}
		String method = request.getMethod();
		if (!"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)) {
			return false;
		}
		String path = request.getRequestURI();
		String contextPath = request.getContextPath();
		if (contextPath != null && !contextPath.isEmpty() && path.startsWith(contextPath)) {
			path = path.substring(contextPath.length());
		}
		// Self-hosted immutable WOFF2 font files under /fonts/ are always cached immutably.
		if (path.startsWith("/fonts/") && path.endsWith(".woff2")) {
			return true;
		}
		String version = request.getParameter("v");
		if (version == null || version.isBlank()) {
			return false;
		}
		for (String prefix : STATIC_PREFIXES) {
			if (path.startsWith(prefix)) {
				return true;
			}
		}
		return false;
	}

	private static final class ImmutableCacheControlResponseWrapper extends HttpServletResponseWrapper {

		ImmutableCacheControlResponseWrapper(HttpServletResponse response) {
			super(response);
		}

		@Override
		public void setHeader(String name, String value) {
			super.setHeader(name, rewriteIfCacheable(name, value));
		}

		@Override
		public void addHeader(String name, String value) {
			super.addHeader(name, rewriteIfCacheable(name, value));
		}

		private static String rewriteIfCacheable(String name, String value) {
			if (HttpHeaders.CACHE_CONTROL.equalsIgnoreCase(name) && value != null) {
				String lower = value.toLowerCase(Locale.ROOT);
				if (lower.contains("max-age=") && !lower.contains("no-cache") && !lower.contains("no-store")) {
					return IMMUTABLE_CACHE_CONTROL;
				}
			}
			return value;
		}

	}

}
