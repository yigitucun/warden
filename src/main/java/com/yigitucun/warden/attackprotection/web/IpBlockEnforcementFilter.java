package com.yigitucun.warden.attackprotection.web;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.domain.SecurityIpBlock;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.infrastructure.SecurityConfiguration;
import com.yigitucun.warden.web.WardenLocaleConfiguration;
import com.yigitucun.warden.web.WardenLocalizer;
import gg.jte.TemplateEngine;
import gg.jte.output.StringOutput;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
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

/**
 * Enforces active {@code security_ip_blocks} on authentication, registration,
 * password-reset, OAuth2 protocol, and Admin REST API endpoints before expensive
 * Argon2 verification or token processing runs.
 */
public class IpBlockEnforcementFilter extends OncePerRequestFilter {

	private static final String REALMS_PREFIX = "/realms/";
	private static final String ADMIN_API_PREFIX = "/api/v1";
	private static final String ADMIN_API_REALMS_PREFIX = "/api/v1/realms/";
	private static final long DEFAULT_RETRY_AFTER_SECONDS = 900L;
	private static final String TOO_MANY_REQUESTS_MESSAGE = "Too many requests. Please try again later.";

	private final AttackProtectionPolicyService policyService;
	private final SecurityEventRecorder securityEventRecorder;
	private final RealmService realmService;
	private final OAuth2ClientService oauth2ClientService;
	private final TemplateEngine templateEngine;
	private final WardenLocalizer localizer;
	private final LocaleResolver localeResolver;
	private final Clock clock;
	private final JsonMapper jsonMapper = JsonMapper.builder().build();

	public IpBlockEnforcementFilter(
			AttackProtectionPolicyService policyService,
			SecurityEventRecorder securityEventRecorder,
			RealmService realmService,
			OAuth2ClientService oauth2ClientService,
			TemplateEngine templateEngine,
			WardenLocalizer localizer,
			LocaleResolver localeResolver
	) {
		this(
				policyService,
				securityEventRecorder,
				realmService,
				oauth2ClientService,
				templateEngine,
				localizer,
				localeResolver,
				Clock.systemUTC()
		);
	}

	public IpBlockEnforcementFilter(
			AttackProtectionPolicyService policyService,
			SecurityEventRecorder securityEventRecorder,
			RealmService realmService,
			TemplateEngine templateEngine,
			WardenLocalizer localizer,
			LocaleResolver localeResolver
	) {
		this(
				policyService,
				securityEventRecorder,
				realmService,
				null,
				templateEngine,
				localizer,
				localeResolver,
				Clock.systemUTC()
		);
	}

	IpBlockEnforcementFilter(
			AttackProtectionPolicyService policyService,
			SecurityEventRecorder securityEventRecorder,
			RealmService realmService,
			OAuth2ClientService oauth2ClientService,
			TemplateEngine templateEngine,
			WardenLocalizer localizer,
			LocaleResolver localeResolver,
			Clock clock
	) {
		this.policyService = policyService;
		this.securityEventRecorder = securityEventRecorder;
		this.realmService = realmService;
		this.oauth2ClientService = oauth2ClientService;
		this.templateEngine = templateEngine;
		this.localizer = localizer;
		this.localeResolver = localeResolver;
		this.clock = clock;
	}

	@Override
	protected boolean shouldNotFilter(HttpServletRequest request) {
		String path = extractNormalizedPath(request);
		if (isExcludedPath(path)) {
			return true;
		}
		if (isAdminApiPath(path)) {
			return false;
		}
		String method = request.getMethod();
		if ("POST".equalsIgnoreCase(method)) {
			return resolveRealmSlug(path) == null && !isOAuth2PostPath(path);
		}
		if ("GET".equalsIgnoreCase(method)) {
			return !isOAuth2InteractiveGetPath(path);
		}
		return true;
	}

	@Override
	protected void doFilterInternal(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain filterChain
	) throws ServletException, IOException {
		String path = extractNormalizedPath(request);
		boolean adminApi = isAdminApiPath(path);
		String realmSlug = adminApi ? resolveAdminApiRealmSlug(path) : resolveRealmSlugOrOAuth2(path);
		if (realmSlug == null) {
			filterChain.doFilter(request, response);
			return;
		}

		Realm realm = RealmContext.currentOptional()
				.orElseGet(() -> this.realmService.findByName(realmSlug).orElse(null));
		if (realm == null) {
			filterChain.doFilter(request, response);
			return;
		}

		String clientIp = ClientIpResolver.resolve(request);
		Optional<SecurityIpBlock> activeBlock = this.policyService.findActiveIpBlock(realm.id(), clientIp);
		if (activeBlock.isEmpty() && adminApi && !Realm.MASTER_NAME.equals(realm.name())) {
			activeBlock = this.realmService.findByName(Realm.MASTER_NAME)
					.flatMap(master -> this.policyService.findActiveIpBlock(master.id(), clientIp));
		}
		if (activeBlock.isEmpty()) {
			filterChain.doFilter(request, response);
			return;
		}

		String clientKey = ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService);
		String connectionKey = resolveConnectionKey(path);
		this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.IP_THROTTLE_BLOCK, clientKey, connectionKey);

		long retryAfter = computeRetryAfterSeconds(activeBlock.get(), Instant.now(this.clock));
		response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
		response.setHeader(HttpHeaders.RETRY_AFTER, Long.toString(retryAfter));
		applySecurityHeaders(response);

		if (adminApi) {
			writeProblemDetailJson(request, response);
		}
		else if (isOAuth2BackChannelPath(path)) {
			writeOAuth2ErrorJson(response);
		}
		else if (prefersHtml(request)) {
			writeHtmlErrorPage(request, response);
		}
		else {
			writeApiErrorJson(response);
		}
	}

	private static long computeRetryAfterSeconds(SecurityIpBlock block, Instant now) {
		if (block.expiresAt() == null) {
			return DEFAULT_RETRY_AFTER_SECONDS;
		}
		long seconds = block.expiresAt().getEpochSecond() - now.getEpochSecond();
		return Math.max(1L, seconds);
	}

	private static void applySecurityHeaders(HttpServletResponse response) {
		response.setHeader("Content-Security-Policy", SecurityConfiguration.CONTENT_SECURITY_POLICY);
		response.setHeader("X-Content-Type-Options", "nosniff");
		response.setHeader("X-Frame-Options", "DENY");
		response.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
		response.setHeader("Permissions-Policy", SecurityConfiguration.PERMISSIONS_POLICY);
		response.setHeader(HttpHeaders.CACHE_CONTROL, "no-cache, no-store, max-age=0, must-revalidate");
	}

	private void writeOAuth2ErrorJson(HttpServletResponse response) throws IOException {
		response.setContentType(MediaType.APPLICATION_JSON_VALUE);
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		ObjectNode body = this.jsonMapper.createObjectNode();
		body.put("error", "too_many_requests");
		body.put("error_description", TOO_MANY_REQUESTS_MESSAGE);
		response.getWriter().write(this.jsonMapper.writeValueAsString(body));
	}

	private void writeProblemDetailJson(HttpServletRequest request, HttpServletResponse response) throws IOException {
		ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.TOO_MANY_REQUESTS, TOO_MANY_REQUESTS_MESSAGE);
		problem.setTitle(HttpStatus.TOO_MANY_REQUESTS.getReasonPhrase());
		problem.setInstance(URI.create(request.getRequestURI()));
		response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		response.getWriter().write(this.jsonMapper.writeValueAsString(problem));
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
		Cookie[] cookies = request.getCookies();
		if (cookies != null) {
			for (Cookie cookie : cookies) {
				if (WardenLocaleConfiguration.LANGUAGE_COOKIE_NAME.equals(cookie.getName())) {
					return this.localeResolver.resolveLocale(request);
				}
			}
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

	private static boolean prefersHtml(HttpServletRequest request) {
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

	private static String extractNormalizedPath(HttpServletRequest request) {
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

	static boolean isExcludedPath(String normalizedPath) {
		return "/admin".equals(normalizedPath) || normalizedPath.startsWith("/admin/")
				|| "/actuator".equals(normalizedPath) || normalizedPath.startsWith("/actuator/")
				|| "/error".equals(normalizedPath) || normalizedPath.startsWith("/error/");
	}

	static String resolveConnectionKey(String normalizedPath) {
		if (normalizedPath == null) {
			return "password";
		}
		if (isAdminApiPath(normalizedPath)) {
			return "admin_api";
		}
		if (normalizedPath.contains("/oauth2/")) {
			return "oauth2";
		}
		if (normalizedPath.endsWith("/login/passkey/options") || normalizedPath.endsWith("/login/passkey/verify")) {
			return "passkey";
		}
		if (normalizedPath.endsWith("/login/mfa") || normalizedPath.endsWith("/login/mfa/email/send")) {
			return "mfa";
		}
		if (normalizedPath.endsWith("/register") || normalizedPath.endsWith("/invitations/accept")) {
			return "signup";
		}
		if (normalizedPath.endsWith("/forgot-password") || normalizedPath.endsWith("/reset-password")) {
			return "password_reset";
		}
		return "password";
	}

	static boolean isAdminApiPath(String normalizedPath) {
		return ADMIN_API_PREFIX.equals(normalizedPath) || normalizedPath.startsWith(ADMIN_API_PREFIX + "/");
	}

	static String resolveAdminApiRealmSlug(String normalizedPath) {
		if (normalizedPath.startsWith(ADMIN_API_REALMS_PREFIX)) {
			String remainder = normalizedPath.substring(ADMIN_API_REALMS_PREFIX.length());
			int slashIndex = remainder.indexOf('/');
			String slug = slashIndex >= 0 ? remainder.substring(0, slashIndex) : remainder;
			if (!slug.isBlank()) {
				return slug;
			}
		}
		return Realm.MASTER_NAME;
	}

	private static boolean isOAuth2PostPath(String normalizedPath) {
		String subPath = extractRealmSubPath(normalizedPath);
		if (subPath == null) {
			return false;
		}
		return switch (subPath) {
			case "/oauth2/token", "/oauth2/introspect", "/oauth2/revoke",
					"/oauth2/device_authorization", "/oauth2/device_verification",
					"/oauth2/authorize", "/oauth2/callback-confirmation" -> true;
			default -> false;
		};
	}

	private static boolean isOAuth2InteractiveGetPath(String normalizedPath) {
		String subPath = extractRealmSubPath(normalizedPath);
		if (subPath == null) {
			return false;
		}
		return "/oauth2/authorize".equals(subPath) || "/oauth2/device_verification".equals(subPath);
	}

	private static boolean isOAuth2BackChannelPath(String normalizedPath) {
		String subPath = extractRealmSubPath(normalizedPath);
		if (subPath == null) {
			return false;
		}
		return switch (subPath) {
			case "/oauth2/token", "/oauth2/introspect", "/oauth2/revoke", "/oauth2/device_authorization" -> true;
			default -> false;
		};
	}

	private static String resolveRealmSlugOrOAuth2(String normalizedPath) {
		String slug = resolveRealmSlug(normalizedPath);
		if (slug != null) {
			return slug;
		}
		if (isOAuth2PostPath(normalizedPath) || isOAuth2InteractiveGetPath(normalizedPath)) {
			return extractRealmSlug(normalizedPath);
		}
		return null;
	}

	private static String extractRealmSlug(String normalizedPath) {
		if (!normalizedPath.startsWith(REALMS_PREFIX)) {
			return null;
		}
		String remainder = normalizedPath.substring(REALMS_PREFIX.length());
		int slashIndex = remainder.indexOf('/');
		return slashIndex > 0 ? remainder.substring(0, slashIndex) : null;
	}

	private static String extractRealmSubPath(String normalizedPath) {
		if (!normalizedPath.startsWith(REALMS_PREFIX)) {
			return null;
		}
		String remainder = normalizedPath.substring(REALMS_PREFIX.length());
		int slashIndex = remainder.indexOf('/');
		return slashIndex > 0 ? remainder.substring(slashIndex) : null;
	}

	static String resolveRealmSlug(String normalizedPath) {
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
			case "/login", "/login/mfa", "/login/mfa/email/send", "/login/passkey/options", "/login/passkey/verify",
					"/register", "/invitations/accept", "/forgot-password", "/reset-password" -> realmSlug;
			default -> null;
		};
	}

}
