package com.yigitucun.warden.ratelimit.filter;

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
import com.yigitucun.warden.web.ProtectedEndpointMatcher;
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
		if (isAdminApiPath(path) || ProtectedEndpointMatcher.isScimPath(path)) {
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
		else if (matched.scim()) {
			kind = ErrorResponseKind.SCIM_JSON;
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
		return ProtectedEndpointMatcher.extractNormalizedPath(request);
	}

	static String normalizePath(String rawPath) {
		return ProtectedEndpointMatcher.normalizePath(rawPath);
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
		return ProtectedEndpointMatcher.isAdminApiPath(normalizedPath);
	}

	static MatchedEndpoint resolveTarget(String normalizedPath) {
		if (ProtectedEndpointMatcher.isAdminApiPath(normalizedPath)) {
			String realmSlug = ProtectedEndpointMatcher.resolveAdminApiRealmSlug(normalizedPath);
			return new MatchedEndpoint(RateLimiter.BUCKET_ADMIN_API, false, true, false, realmSlug, normalizedPath);
		}
		String scimRealm = ProtectedEndpointMatcher.extractScimRealmSlug(normalizedPath);
		if (scimRealm != null) {
			return new MatchedEndpoint(RateLimiter.BUCKET_ADMIN_API, false, false, true, scimRealm, normalizedPath);
		}
		String realmSlug = ProtectedEndpointMatcher.extractRealmSlug(normalizedPath);
		String subPath = ProtectedEndpointMatcher.extractRealmSubPath(normalizedPath);
		if (realmSlug == null || subPath == null) {
			return null;
		}
		if (ProtectedEndpointMatcher.isProtectedAuthPostSubPath(subPath)) {
			return new MatchedEndpoint(RateLimiter.BUCKET_AUTH, false, false, false, realmSlug, normalizedPath);
		}
		if (ProtectedEndpointMatcher.isOAuth2TokenPostSubPath(subPath)) {
			return new MatchedEndpoint(RateLimiter.BUCKET_TOKEN, true, false, false, realmSlug, normalizedPath);
		}
		return null;
	}

	record MatchedEndpoint(
			String bucketName,
			boolean oauth2,
			boolean adminApi,
			boolean scim,
			String realmSlug,
			String normalizedPath
	) {
	}

}
