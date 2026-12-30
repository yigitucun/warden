package com.yigitucun.warden.ratelimit.web;

import java.io.IOException;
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
import com.yigitucun.warden.web.SecurityErrorResponseWriter;
import com.yigitucun.warden.web.SecurityErrorResponseWriter.ErrorResponseKind;
import com.yigitucun.warden.web.WardenLocalizer;
import gg.jte.TemplateEngine;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.LocaleResolver;

public class RateLimitingFilter extends OncePerRequestFilter {

	public static final String METRIC_REQUESTS = "warden.ratelimit.requests";
	static final String OUTCOME_ALLOWED = "allowed";
	static final String OUTCOME_REJECTED = "rejected";

	private static final Logger log = LoggerFactory.getLogger(RateLimitingFilter.class);
	private static final String REALMS_PREFIX = "/realms/";
	private static final String ADMIN_API_PREFIX = "/api/v1";
	private static final String ADMIN_API_REALMS_PREFIX = "/api/v1/realms/";
	private static final String TOO_MANY_REQUESTS_MESSAGE = "Too many requests. Please try again later.";

	private final WardenRateLimitProperties properties;
	private final RateLimiter rateLimiter;
	private final AuditLogService auditLogService;
	private final RealmService realmService;
	private final SecurityErrorResponseWriter errorResponseWriter;
	private final @Nullable MeterRegistry meterRegistry;
	private final Map<String, Counter> allowedCounters;
	private final Map<String, Counter> rejectedCounters;

	public RateLimitingFilter(
			WardenRateLimitProperties properties,
			RateLimiter rateLimiter,
			AuditLogService auditLogService,
			RealmService realmService,
			TemplateEngine templateEngine,
			WardenLocalizer localizer,
			LocaleResolver localeResolver
	) {
		this(
				properties,
				rateLimiter,
				auditLogService,
				realmService,
				new SecurityErrorResponseWriter(templateEngine, localizer, localeResolver),
				null
		);
	}

	public RateLimitingFilter(
			WardenRateLimitProperties properties,
			RateLimiter rateLimiter,
			AuditLogService auditLogService,
			RealmService realmService,
			TemplateEngine templateEngine,
			WardenLocalizer localizer,
			LocaleResolver localeResolver,
			@Nullable MeterRegistry meterRegistry
	) {
		this(
				properties,
				rateLimiter,
				auditLogService,
				realmService,
				new SecurityErrorResponseWriter(templateEngine, localizer, localeResolver),
				meterRegistry
		);
	}

	public RateLimitingFilter(
			WardenRateLimitProperties properties,
			RateLimiter rateLimiter,
			AuditLogService auditLogService,
			RealmService realmService,
			SecurityErrorResponseWriter errorResponseWriter,
			@Nullable MeterRegistry meterRegistry
	) {
		this.properties = properties;
		this.rateLimiter = rateLimiter;
		this.auditLogService = auditLogService;
		this.realmService = realmService;
		this.errorResponseWriter = errorResponseWriter;
		this.meterRegistry = meterRegistry;
		if (meterRegistry != null) {
			this.allowedCounters = Map.of(
					RateLimiter.BUCKET_AUTH, registerRequestCounter(meterRegistry, RateLimiter.BUCKET_AUTH, OUTCOME_ALLOWED),
					RateLimiter.BUCKET_TOKEN, registerRequestCounter(meterRegistry, RateLimiter.BUCKET_TOKEN, OUTCOME_ALLOWED),
					RateLimiter.BUCKET_ADMIN_API, registerRequestCounter(meterRegistry, RateLimiter.BUCKET_ADMIN_API, OUTCOME_ALLOWED)
			);
			this.rejectedCounters = Map.of(
					RateLimiter.BUCKET_AUTH, registerRequestCounter(meterRegistry, RateLimiter.BUCKET_AUTH, OUTCOME_REJECTED),
					RateLimiter.BUCKET_TOKEN, registerRequestCounter(meterRegistry, RateLimiter.BUCKET_TOKEN, OUTCOME_REJECTED),
					RateLimiter.BUCKET_ADMIN_API, registerRequestCounter(meterRegistry, RateLimiter.BUCKET_ADMIN_API, OUTCOME_REJECTED)
			);
		}
		else {
			this.allowedCounters = Map.of();
			this.rejectedCounters = Map.of();
		}
	}

	private static Counter registerRequestCounter(MeterRegistry meterRegistry, String bucket, String outcome) {
		return Counter.builder(METRIC_REQUESTS)
				.description("Total HTTP requests evaluated by Warden rate limiter")
				.tag("bucket", bucket)
				.tag("outcome", outcome)
				.register(meterRegistry);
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
		recordRateLimitDecision(matched.bucketName(), decision.allowed());
		if (decision.allowed()) {
			filterChain.doFilter(request, response);
			return;
		}

		if (decision.firstRejection()) {
			recordAuditEvent(request, matched, clientIp);
		}

		ErrorResponseKind kind;
		if (matched.adminApi()) {
			kind = ErrorResponseKind.PROBLEM_DETAIL;
		}
		else if (matched.oauth2()) {
			kind = ErrorResponseKind.OAUTH2_JSON;
		}
		else {
			kind = ErrorResponseKind.HTML_OR_API_JSON;
		}

		this.errorResponseWriter.writeRetryableErrorResponse(
				request,
				response,
				HttpStatus.TOO_MANY_REQUESTS,
				decision.retryAfterSeconds(),
				SecurityErrorResponseWriter.STRICT_ERROR_CSP,
				SecurityErrorResponseWriter.DEFAULT_PERMISSIONS_POLICY,
				kind,
				TOO_MANY_REQUESTS_MESSAGE,
				"too_many_requests",
				"error.429.title",
				"error.429.message"
		);
	}

	private void recordRateLimitDecision(String bucketName, boolean allowed) {
		if (this.meterRegistry == null) {
			return;
		}
		Counter counter = (allowed ? this.allowedCounters : this.rejectedCounters).get(bucketName);
		if (counter != null) {
			counter.increment();
		}
		else {
			registerRequestCounter(this.meterRegistry, "other", allowed ? OUTCOME_ALLOWED : OUTCOME_REJECTED)
					.increment();
		}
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

	static boolean prefersHtml(HttpServletRequest request) {
		return SecurityErrorResponseWriter.prefersHtml(request);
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
			case "/login", "/login/discover", "/login/email", "/login/email/verify", "/login/email/resend", "/login/magic",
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
