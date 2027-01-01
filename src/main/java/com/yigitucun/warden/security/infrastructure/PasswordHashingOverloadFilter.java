package com.yigitucun.warden.security.infrastructure;

import java.io.IOException;

import com.yigitucun.warden.credential.application.PasswordHashingOverloadedException;
import com.yigitucun.warden.web.SecurityErrorResponseWriter;
import com.yigitucun.warden.web.SecurityErrorResponseWriter.ErrorResponseKind;
import com.yigitucun.warden.web.SecurityHeaderConstants;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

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

	private final SecurityErrorResponseWriter errorResponseWriter;

	public PasswordHashingOverloadFilter(SecurityErrorResponseWriter errorResponseWriter) {
		this.errorResponseWriter = errorResponseWriter;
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
		String path = extractPath(request);
		ErrorResponseKind kind;
		if (isOAuth2Endpoint(path)) {
			kind = ErrorResponseKind.OAUTH2_JSON;
		}
		else if (path.startsWith("/api/")) {
			kind = ErrorResponseKind.PROBLEM_DETAIL;
		}
		else {
			kind = ErrorResponseKind.HTML_OR_API_JSON;
		}

		this.errorResponseWriter.writeRetryableErrorResponse(
				request,
				response,
				HttpStatus.SERVICE_UNAVAILABLE,
				ex.getRetryAfterSeconds(),
				SecurityHeaderConstants.CONTENT_SECURITY_POLICY,
				SecurityHeaderConstants.PERMISSIONS_POLICY,
				kind,
				SERVICE_UNAVAILABLE_MESSAGE,
				"temporarily_unavailable",
				"error.503.title",
				"error.503.description"
		);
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
