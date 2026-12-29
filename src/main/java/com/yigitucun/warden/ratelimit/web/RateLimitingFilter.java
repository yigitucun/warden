package com.yigitucun.warden.ratelimit.web;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.ratelimit.application.RateLimitResult;
import com.yigitucun.warden.ratelimit.application.RateLimiter;
import com.yigitucun.warden.ratelimit.infrastructure.WardenRateLimitProperties;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.web.WardenLocaleConfiguration;
import com.yigitucun.warden.web.WardenLocalizer;
import gg.jte.TemplateEngine;
import gg.jte.output.StringOutput;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.i18n.LocaleContext;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.InvalidMediaTypeException;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.util.MimeTypeUtils;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.LocaleResolver;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

public class RateLimitingFilter extends OncePerRequestFilter {

	private static final Logger log = LoggerFactory.getLogger(RateLimitingFilter.class);
	private static final String REALMS_PREFIX = "/realms/";
	private static final String ADMIN_API_PREFIX = "/api/v1";
	private static final String ADMIN_API_REALMS_PREFIX = "/api/v1/realms/";
	private static final String TOO_MANY_REQUESTS_MESSAGE = "Too many requests. Please try again later.";
	private static final String CONTENT_SECURITY_POLICY =
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
					+ "font-src 'self'; img-src 'self' data:; connect-src 'self'; "
					+ "base-uri 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'none'";
	private static final String PERMISSIONS_POLICY =
			"geolocation=(), microphone=(), camera=(), payment=(), usb=()";

	private final WardenRateLimitProperties properties;
	private final RateLimiter rateLimiter;
	private final AuditLogService auditLogService;
	private final RealmService realmService;
	private final TemplateEngine templateEngine;
	private final WardenLocalizer localizer;
	private final LocaleResolver localeResolver;
	private final JsonMapper jsonMapper = JsonMapper.builder().build();

	public RateLimitingFilter(
			WardenRateLimitProperties properties,
			RateLimiter rateLimiter,
			AuditLogService auditLogService,
			RealmService realmService,
			TemplateEngine templateEngine,
			WardenLocalizer localizer,
			LocaleResolver localeResolver
	) {
		this.properties = properties;
		this.rateLimiter = rateLimiter;
		this.auditLogService = auditLogService;
		this.realmService = realmService;
		this.templateEngine = templateEngine;
		this.localizer = localizer;
		this.localeResolver = localeResolver;
	}

	@Override
	protected boolean shouldNotFilter(HttpServletRequest request) {
		if (!this.properties.isEnabled()) {
			return true;
		}
		String path = extractNormalizedPath(request);
		if (isSkippedPath(path)) {
			return true;
		}
		if (isAdminApiPath(path)) {
			return false;
		}
		return !"POST".equalsIgnoreCase(request.getMethod());
	}

	@Override
	protected void doFilterInternal(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain filterChain
	) throws ServletException, IOException {
		String normalizedPath = extractNormalizedPath(request);
		MatchedEndpoint matched = resolveTarget(normalizedPath);
		if (matched == null) {
			filterChain.doFilter(request, response);
			return;
		}

		// Strictly resolve client IP via getRemoteAddr() without parsing X-Forwarded-For or X-Real-IP manually
		String clientIp = request.getRemoteAddr();
		RateLimitResult decision = this.rateLimiter.tryAcquire(matched.bucketName(), clientIp);
		if (decision.allowed()) {
			filterChain.doFilter(request, response);
			return;
		}

		if (decision.firstRejection()) {
			recordAuditEvent(request, matched, clientIp);
		}

		long retryAfterSeconds = Math.max(1L, decision.retryAfterSeconds());
		response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
		response.setHeader(HttpHeaders.RETRY_AFTER, Long.toString(retryAfterSeconds));
		applySecurityHeaders(response);

		if (matched.adminApi()) {
			writeProblemDetailJson(request, response);
		}
		else if (matched.oauth2()) {
			writeOAuth2ErrorJson(response);
		}
		else if (prefersHtml(request)) {
			writeHtmlErrorPage(request, response);
		}
		else {
			writeApiErrorJson(response);
		}
	}

	private static void applySecurityHeaders(HttpServletResponse response) {
		response.setHeader("Content-Security-Policy", CONTENT_SECURITY_POLICY);
		response.setHeader("X-Content-Type-Options", "nosniff");
		response.setHeader("X-Frame-Options", "DENY");
		response.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
		response.setHeader("Permissions-Policy", PERMISSIONS_POLICY);
		response.setHeader(HttpHeaders.CACHE_CONTROL, "no-cache, no-store, max-age=0, must-revalidate");
	}

	private void recordAuditEvent(HttpServletRequest request, MatchedEndpoint matched, String clientIp) {
		try {
			UUID realmId = RealmContext.currentOptional()
					.map(Realm::id)
					.orElseGet(() -> this.realmService.findByName(matched.realmSlug())
							.map(Realm::id)
							.orElse(null));
			this.auditLogService.record(
					realmId,
					null,
					null,
					AuditAction.RATE_LIMIT_EXCEEDED,
					"RATE_LIMIT",
					matched.bucketName(),
					clientIp,
					request.getHeader(HttpHeaders.USER_AGENT),
					"bucket=" + matched.bucketName() + ", endpoint=" + matched.normalizedPath()
			);
		}
		catch (RuntimeException ex) {
			log.warn("Failed to record rate limit audit event for bucket={}", matched.bucketName(), ex);
		}
	}

	private void writeProblemDetailJson(HttpServletRequest request, HttpServletResponse response) throws IOException {
		ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.TOO_MANY_REQUESTS, TOO_MANY_REQUESTS_MESSAGE);
		problem.setTitle(HttpStatus.TOO_MANY_REQUESTS.getReasonPhrase());
		problem.setInstance(URI.create(request.getRequestURI()));
		response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		response.getWriter().write(this.jsonMapper.writeValueAsString(problem));
	}

	private void writeOAuth2ErrorJson(HttpServletResponse response) throws IOException {
		response.setContentType(MediaType.APPLICATION_JSON_VALUE);
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		ObjectNode body = this.jsonMapper.createObjectNode();
		body.put("error", "too_many_requests");
		body.put("error_description", TOO_MANY_REQUESTS_MESSAGE);
		response.getWriter().write(this.jsonMapper.writeValueAsString(body));
	}

	private void writeApiErrorJson(HttpServletResponse response) throws IOException {
		response.setContentType(MediaType.APPLICATION_JSON_VALUE);
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		ObjectNode body = this.jsonMapper.createObjectNode();
		body.put("status", HttpStatus.TOO_MANY_REQUESTS.value());
		body.put("error", HttpStatus.TOO_MANY_REQUESTS.getReasonPhrase());
		body.put("message", TOO_MANY_REQUESTS_MESSAGE);
		response.getWriter().write(this.jsonMapper.writeValueAsString(body));
	}

	private void writeHtmlErrorPage(HttpServletRequest request, HttpServletResponse response) throws IOException {
		LocaleContext previousContext = LocaleContextHolder.getLocaleContext();
		Locale resolvedLocale = resolveLocale(request);
		LocaleContextHolder.setLocale(resolvedLocale);
		try {
			String errorTitle = this.localizer.text("error.429.title");
			String errorMessage = this.localizer.text("error.429.message");
			StringOutput output = new StringOutput();
			this.templateEngine.render(
					"pages/error.jte",
					Map.of(
							"localizer", this.localizer,
							"statusCode", HttpStatus.TOO_MANY_REQUESTS.value(),
							"errorTitle", errorTitle,
							"errorDescription", errorMessage
					),
					output
			);
			response.setContentType(MediaType.TEXT_HTML_VALUE);
			response.setCharacterEncoding(StandardCharsets.UTF_8.name());
			response.getWriter().write(output.toString());
		}
		finally {
			LocaleContextHolder.setLocaleContext(previousContext);
		}
	}

	private Locale resolveLocale(HttpServletRequest request) {
		if (hasLanguageCookie(request)) {
			return this.localeResolver.resolveLocale(request);
		}
		String acceptLanguage = request.getHeader(HttpHeaders.ACCEPT_LANGUAGE);
		if (acceptLanguage != null && !acceptLanguage.isBlank()) {
			Locale requestLocale = request.getLocale();
			if (requestLocale != null) {
				return requestLocale;
			}
		}
		return this.localeResolver.resolveLocale(request);
	}

	private static boolean hasLanguageCookie(HttpServletRequest request) {
		Cookie[] cookies = request.getCookies();
		if (cookies == null) {
			return false;
		}
		for (Cookie cookie : cookies) {
			if (WardenLocaleConfiguration.LANGUAGE_COOKIE_NAME.equals(cookie.getName())) {
				return true;
			}
		}
		return false;
	}

	static boolean prefersHtml(HttpServletRequest request) {
		String acceptHeader = request.getHeader(HttpHeaders.ACCEPT);
		if (acceptHeader == null || acceptHeader.isBlank()) {
			return false;
		}
		try {
			List<MediaType> mediaTypes = MediaType.parseMediaTypes(acceptHeader);
			MimeTypeUtils.sortBySpecificity(mediaTypes);
			for (MediaType mediaType : mediaTypes) {
				if (mediaType.isWildcardType()) {
					continue;
				}
				if (MediaType.TEXT_HTML.isCompatibleWith(mediaType)
						|| MediaType.APPLICATION_XHTML_XML.isCompatibleWith(mediaType)) {
					return mediaType.getQualityValue() > 0;
				}
				if (MediaType.APPLICATION_JSON.isCompatibleWith(mediaType)
						|| MediaType.APPLICATION_PROBLEM_JSON.isCompatibleWith(mediaType)) {
					return false;
				}
			}
		}
		catch (InvalidMediaTypeException ignored) {
			return false;
		}
		return false;
	}

	static String extractNormalizedPath(HttpServletRequest request) {
		String uri = request.getRequestURI();
		if (uri == null || uri.isEmpty()) {
			return "/";
		}
		String contextPath = request.getContextPath();
		String raw = (contextPath != null && !contextPath.isEmpty() && uri.startsWith(contextPath))
				? uri.substring(contextPath.length())
				: uri;
		return normalizePath(raw);
	}

	static String normalizePath(String rawPath) {
		if (rawPath == null || rawPath.isEmpty()) {
			return "/";
		}
		StringBuilder sb = new StringBuilder(rawPath.length());
		boolean inMatrixParam = false;
		boolean lastWasSlash = false;
		for (int i = 0; i < rawPath.length(); i++) {
			char c = rawPath.charAt(i);
			if (c == '/') {
				inMatrixParam = false;
				if (!lastWasSlash) {
					sb.append('/');
					lastWasSlash = true;
				}
			}
			else if (c == ';') {
				inMatrixParam = true;
			}
			else if (!inMatrixParam) {
				sb.append(c);
				lastWasSlash = false;
			}
		}
		if (sb.isEmpty()) {
			return "/";
		}
		if (sb.length() > 1 && sb.charAt(sb.length() - 1) == '/') {
			sb.setLength(sb.length() - 1);
		}
		return sb.charAt(0) == '/' ? sb.toString() : "/" + sb;
	}

	static boolean isSkippedPath(String path) {
		return path.startsWith("/css/") || "/css".equals(path)
				|| path.startsWith("/js/") || "/js".equals(path)
				|| path.startsWith("/fonts/") || "/fonts".equals(path)
				|| path.startsWith("/images/") || "/images".equals(path)
				|| path.startsWith("/favicon")
				|| "/actuator/health".equals(path) || path.startsWith("/actuator/health/")
				|| "/error".equals(path) || path.startsWith("/error/");
	}

	static boolean isAdminApiPath(String normalizedPath) {
		return ADMIN_API_PREFIX.equals(normalizedPath) || normalizedPath.startsWith(ADMIN_API_PREFIX + "/");
	}

	static MatchedEndpoint resolveTarget(String normalizedPath) {
		if (isAdminApiPath(normalizedPath)) {
			String realmSlug = Realm.MASTER_NAME;
			if (normalizedPath.startsWith(ADMIN_API_REALMS_PREFIX)) {
				String remainder = normalizedPath.substring(ADMIN_API_REALMS_PREFIX.length());
				int slashIndex = remainder.indexOf('/');
				String candidate = slashIndex >= 0 ? remainder.substring(0, slashIndex) : remainder;
				if (!candidate.isBlank()) {
					realmSlug = candidate;
				}
			}
			return new MatchedEndpoint(RateLimiter.BUCKET_ADMIN_API, false, true, realmSlug, normalizedPath);
		}
		if (!normalizedPath.startsWith(REALMS_PREFIX)) {
			return null;
		}
		String remainder = normalizedPath.substring(REALMS_PREFIX.length());
		int slashIndex = remainder.indexOf('/');
		if (slashIndex <= 0) {
			return null;
		}
		String realmSlug = remainder.substring(0, slashIndex);
		String subPath = remainder.substring(slashIndex);

		return switch (subPath) {
			case "/login", "/login/email", "/login/email/verify", "/login/email/resend", "/login/magic",
					"/login/mfa", "/login/mfa/email/send", "/login/passkey/options", "/login/passkey/verify",
					"/register", "/waitlist", "/verify-email/code", "/resend-verification", "/invitations/accept",
					"/forgot-password", "/reset-password",
					"/oauth2/device_verification" ->
					new MatchedEndpoint(RateLimiter.BUCKET_AUTH, false, false, realmSlug, normalizedPath);
			case "/oauth2/token", "/oauth2/introspect", "/oauth2/revoke",
					"/oauth2/device_authorization" ->
					new MatchedEndpoint(RateLimiter.BUCKET_TOKEN, true, false, realmSlug, normalizedPath);
			default -> null;
		};
	}

	record MatchedEndpoint(
			String bucketName,
			boolean oauth2,
			boolean adminApi,
			String realmSlug,
			String normalizedPath
	) {
	}

}
