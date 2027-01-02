package com.yigitucun.warden.web;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import gg.jte.TemplateEngine;
import gg.jte.output.StringOutput;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.i18n.LocaleContext;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.InvalidMediaTypeException;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.stereotype.Component;
import org.springframework.util.MimeTypeUtils;
import org.springframework.web.servlet.LocaleResolver;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Shared HTTP error response writer for servlet security filters (rate limiting,
 * overload shedding) that short-circuit before Spring MVC controller dispatch.
 * Renders localized HTML, RFC 9457 ProblemDetail JSON, RFC 6749 OAuth2 error JSON,
 * or standard API JSON while applying strict security response headers.
 */
@Component
public class SecurityErrorResponseWriter {

	public static final String STRICT_ERROR_CSP =
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
					+ "font-src 'self'; img-src 'self' data:; connect-src 'self'; "
					+ "base-uri 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'none'";

	public static final String DEFAULT_PERMISSIONS_POLICY = SecurityHeaderConstants.PERMISSIONS_POLICY;
	private static final String SCIM_MEDIA_TYPE_UTF8_VALUE = "application/scim+json;charset=UTF-8";
	private static final String SCIM_ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error";

	private final TemplateEngine templateEngine;
	private final WardenLocalizer localizer;
	private final LocaleResolver localeResolver;
	private final @Nullable RealmService realmService;
	private final @Nullable RealmBrandingService realmBrandingService;
	private final JsonMapper jsonMapper = JsonMapper.builder().build();

	@Autowired
	public SecurityErrorResponseWriter(
			TemplateEngine templateEngine,
			WardenLocalizer localizer,
			LocaleResolver localeResolver,
			@Nullable RealmService realmService,
			@Nullable RealmBrandingService realmBrandingService
	) {
		this.templateEngine = templateEngine;
		this.localizer = localizer;
		this.localeResolver = localeResolver;
		this.realmService = realmService;
		this.realmBrandingService = realmBrandingService;
	}

	public SecurityErrorResponseWriter(
			TemplateEngine templateEngine,
			WardenLocalizer localizer,
			LocaleResolver localeResolver
	) {
		this(templateEngine, localizer, localeResolver, null, null);
	}

	public void writeRetryableErrorResponse(
			HttpServletRequest request,
			HttpServletResponse response,
			HttpStatus status,
			long retryAfterSeconds,
			String contentSecurityPolicy,
			String permissionsPolicy,
			ErrorResponseKind kind,
			String message,
			String oauth2ErrorCode,
			String htmlTitleKey,
			String htmlDescriptionKey
	) throws IOException {
		long safeRetryAfter = Math.max(1L, retryAfterSeconds);
		response.setStatus(status.value());
		response.setHeader(HttpHeaders.RETRY_AFTER, Long.toString(safeRetryAfter));
		applySecurityHeaders(response, contentSecurityPolicy, permissionsPolicy);

		switch (kind) {
			case PROBLEM_DETAIL -> writeProblemDetailJson(request, response, status, message);
			case OAUTH2_JSON -> writeOAuth2ErrorJson(response, oauth2ErrorCode, message);
			case SCIM_JSON -> writeScimErrorJson(response, status, message);
			case HTML_OR_API_JSON -> {
				if (prefersHtml(request)) {
					writeHtmlErrorPage(request, response, status, htmlTitleKey, htmlDescriptionKey);
				}
				else {
					writeApiErrorJson(response, status, message);
				}
			}
		}
	}

	public static void applySecurityHeaders(
			HttpServletResponse response,
			String contentSecurityPolicy,
			String permissionsPolicy
	) {
		response.setHeader("Content-Security-Policy", contentSecurityPolicy);
		response.setHeader("X-Content-Type-Options", "nosniff");
		response.setHeader("X-Frame-Options", "DENY");
		response.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
		response.setHeader("Permissions-Policy", permissionsPolicy);
		response.setHeader(HttpHeaders.CACHE_CONTROL, "no-cache, no-store, max-age=0, must-revalidate");
	}

	public void writeProblemDetailJson(
			HttpServletRequest request,
			HttpServletResponse response,
			HttpStatus status,
			String detail
	) throws IOException {
		ProblemDetail problem = ProblemDetail.forStatusAndDetail(status, detail);
		problem.setTitle(status.getReasonPhrase());
		problem.setInstance(URI.create(request.getRequestURI()));
		response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		response.getWriter().write(this.jsonMapper.writeValueAsString(problem));
	}

	public void writeOAuth2ErrorJson(
			HttpServletResponse response,
			String errorCode,
			String description
	) throws IOException {
		response.setContentType(MediaType.APPLICATION_JSON_VALUE);
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		ObjectNode body = this.jsonMapper.createObjectNode();
		body.put("error", errorCode);
		body.put("error_description", description);
		response.getWriter().write(this.jsonMapper.writeValueAsString(body));
	}

	public void writeScimErrorJson(
			HttpServletResponse response,
			HttpStatus status,
			String detail
	) throws IOException {
		response.setContentType(SCIM_MEDIA_TYPE_UTF8_VALUE);
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		ObjectNode body = this.jsonMapper.createObjectNode();
		ArrayNode schemas = body.putArray("schemas");
		schemas.add(SCIM_ERROR_SCHEMA);
		body.put("status", Integer.toString(status.value()));
		body.put("detail", detail);
		response.getWriter().write(this.jsonMapper.writeValueAsString(body));
	}

	public void writeApiErrorJson(
			HttpServletResponse response,
			HttpStatus status,
			String message
	) throws IOException {
		response.setContentType(MediaType.APPLICATION_JSON_VALUE);
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		ObjectNode body = this.jsonMapper.createObjectNode();
		body.put("status", status.value());
		body.put("error", status.getReasonPhrase());
		body.put("message", message);
		response.getWriter().write(this.jsonMapper.writeValueAsString(body));
	}

	public void writeHtmlErrorPage(
			HttpServletRequest request,
			HttpServletResponse response,
			HttpStatus status,
			String titleKey,
			String descriptionKey
	) throws IOException {
		LocaleContext previousContext = LocaleContextHolder.getLocaleContext();
		Locale resolvedLocale = resolveLocale(request);
		LocaleContextHolder.setLocale(resolvedLocale);
		try {
			String errorTitle = this.localizer.text(titleKey);
			String errorDescription = this.localizer.text(descriptionKey);
			Map<String, Object> model = new HashMap<>();
			model.put("localizer", this.localizer);
			model.put("statusCode", status.value());
			model.put("errorTitle", errorTitle);
			model.put("errorDescription", errorDescription);
			resolveErrorRealm(request).ifPresent(realm -> {
				model.put("realmName", realm.name());
				if (this.realmBrandingService != null) {
					this.realmBrandingService.findByRealmId(realm.id())
							.ifPresent(branding -> model.put("realmBranding", branding));
				}
			});
			StringOutput output = new StringOutput();
			this.templateEngine.render("pages/error.jte", model, output);
			response.setContentType(MediaType.TEXT_HTML_VALUE);
			response.setCharacterEncoding(StandardCharsets.UTF_8.name());
			response.getWriter().write(output.toString());
		}
		finally {
			LocaleContextHolder.setLocaleContext(previousContext);
		}
	}

	public static boolean prefersHtml(HttpServletRequest request) {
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

	private Optional<Realm> resolveErrorRealm(HttpServletRequest request) {
		Optional<Realm> current = RealmContext.currentOptional();
		if (current.isPresent()) {
			return current.filter(Realm::enabled);
		}
		if (this.realmService == null) {
			return Optional.empty();
		}
		String slug = ProtectedEndpointMatcher.extractRealmSlug(
				ProtectedEndpointMatcher.extractNormalizedPath(request));
		if (slug == null || slug.isBlank()) {
			return Optional.empty();
		}
		return this.realmService.findByName(slug).filter(Realm::enabled);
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

	public enum ErrorResponseKind {
		PROBLEM_DETAIL,
		OAUTH2_JSON,
		SCIM_JSON,
		HTML_OR_API_JSON
	}

}
