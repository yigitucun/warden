package com.yigitucun.warden.security.infrastructure;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.yigitucun.warden.credential.application.PasswordHashingOverloadedException;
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
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.InvalidMediaTypeException;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.MimeTypeUtils;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.LocaleResolver;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * Translates {@link PasswordHashingOverloadedException} thrown anywhere in the security
 * filter chains (form login, OAuth2 client authentication) or controllers into a clean
 * HTTP 503 Service Unavailable response with {@code Retry-After} instead of a 500 error.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 15)
public class PasswordHashingOverloadFilter extends OncePerRequestFilter {

	private static final String SERVICE_UNAVAILABLE_MESSAGE =
			"Authentication service is temporarily overloaded. Please try again shortly.";

	private final TemplateEngine templateEngine;
	private final WardenLocalizer localizer;
	private final LocaleResolver localeResolver;
	private final JsonMapper jsonMapper = JsonMapper.builder().build();

	public PasswordHashingOverloadFilter(
			TemplateEngine templateEngine,
			WardenLocalizer localizer,
			LocaleResolver localeResolver
	) {
		this.templateEngine = templateEngine;
		this.localizer = localizer;
		this.localeResolver = localeResolver;
	}

	@Override
	protected void doFilterInternal(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain filterChain
	) throws ServletException, IOException {
		try {
			filterChain.doFilter(request, response);
		}
		catch (Throwable ex) {
			PasswordHashingOverloadedException overloaded = findOverloadedException(ex);
			if (overloaded == null || response.isCommitted()) {
				rethrow(ex);
				return;
			}
			writeOverloadedResponse(request, response, overloaded);
		}
	}

	public static PasswordHashingOverloadedException findOverloadedException(Throwable ex) {
		Throwable current = ex;
		int depth = 0;
		while (current != null && depth < 16) {
			if (current instanceof PasswordHashingOverloadedException overloaded) {
				return overloaded;
			}
			current = current.getCause();
			depth++;
		}
		return null;
	}

	private void writeOverloadedResponse(
			HttpServletRequest request,
			HttpServletResponse response,
			PasswordHashingOverloadedException ex
	) throws IOException {
		long retryAfterSeconds = Math.max(1L, ex.getRetryAfterSeconds());
		response.setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
		response.setHeader(HttpHeaders.RETRY_AFTER, Long.toString(retryAfterSeconds));
		applySecurityHeaders(response);

		String path = extractPath(request);
		if (isOAuth2Endpoint(path)) {
			writeOAuth2ErrorJson(response);
		}
		else if (path.startsWith("/api/")) {
			writeProblemDetailJson(request, response);
		}
		else if (prefersHtml(request)) {
			writeHtmlErrorPage(request, response);
		}
		else {
			writeJsonError(response);
		}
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
		body.put("error", "temporarily_unavailable");
		body.put("error_description", SERVICE_UNAVAILABLE_MESSAGE);
		response.getWriter().write(this.jsonMapper.writeValueAsString(body));
	}

	private void writeProblemDetailJson(HttpServletRequest request, HttpServletResponse response) throws IOException {
		response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		ObjectNode body = this.jsonMapper.createObjectNode();
		body.put("type", "about:blank");
		body.put("title", HttpStatus.SERVICE_UNAVAILABLE.getReasonPhrase());
		body.put("status", HttpStatus.SERVICE_UNAVAILABLE.value());
		body.put("detail", SERVICE_UNAVAILABLE_MESSAGE);
		body.put("instance", request.getRequestURI());
		response.getWriter().write(this.jsonMapper.writeValueAsString(body));
	}

	private void writeJsonError(HttpServletResponse response) throws IOException {
		response.setContentType(MediaType.APPLICATION_JSON_VALUE);
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		ObjectNode body = this.jsonMapper.createObjectNode();
		body.put("status", HttpStatus.SERVICE_UNAVAILABLE.value());
		body.put("error", HttpStatus.SERVICE_UNAVAILABLE.getReasonPhrase());
		body.put("message", SERVICE_UNAVAILABLE_MESSAGE);
		response.getWriter().write(this.jsonMapper.writeValueAsString(body));
	}

	private void writeHtmlErrorPage(HttpServletRequest request, HttpServletResponse response) throws IOException {
		LocaleContext previousContext = LocaleContextHolder.getLocaleContext();
		Locale resolvedLocale = resolveLocale(request);
		LocaleContextHolder.setLocale(resolvedLocale);
		try {
			String errorTitle = this.localizer.text("error.503.title");
			String errorDescription = this.localizer.text("error.503.description");
			StringOutput output = new StringOutput();
			this.templateEngine.render(
					"pages/error.jte",
					Map.of(
							"localizer", this.localizer,
							"statusCode", HttpStatus.SERVICE_UNAVAILABLE.value(),
							"errorTitle", errorTitle,
							"errorDescription", errorDescription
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

	private static String extractPath(HttpServletRequest request) {
		String uri = request.getRequestURI();
		if (uri == null || uri.isEmpty()) {
			return "/";
		}
		String contextPath = request.getContextPath();
		return (contextPath != null && !contextPath.isEmpty() && uri.startsWith(contextPath))
				? uri.substring(contextPath.length())
				: uri;
	}

	private static boolean isOAuth2Endpoint(String path) {
		return path.contains("/oauth2/token")
				|| path.contains("/oauth2/introspect")
				|| path.contains("/oauth2/revoke")
				|| path.contains("/oauth2/device_authorization");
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

	private static void rethrow(Throwable ex) throws ServletException, IOException {
		if (ex instanceof ServletException servletException) {
			throw servletException;
		}
		if (ex instanceof IOException ioException) {
			throw ioException;
		}
		if (ex instanceof RuntimeException runtimeException) {
			throw runtimeException;
		}
		if (ex instanceof Error error) {
			throw error;
		}
		throw new ServletException(ex);
	}

}
