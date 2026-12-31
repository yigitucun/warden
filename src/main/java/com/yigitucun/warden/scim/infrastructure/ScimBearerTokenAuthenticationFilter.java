package com.yigitucun.warden.scim.infrastructure;

import java.io.IOException;
import java.util.Optional;

import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.scim.application.ScimTokenService;
import com.yigitucun.warden.scim.domain.ScimPrincipal;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpHeaders;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Stateless bearer-token authentication filter for {@code /realms/{slug}/scim/v2/**}.
 * Enforces strict realm isolation by matching the hashed bearer token against the resolved realm.
 */
final class ScimBearerTokenAuthenticationFilter extends OncePerRequestFilter {

	private static final String BEARER_PREFIX = "Bearer ";
	private static final String REALMS_PREFIX = "/realms/";
	private static final String UNAUTHORIZED_DETAIL = "Invalid or expired SCIM bearer token.";

	private final ScimTokenService scimTokenService;
	private final RealmService realmService;

	ScimBearerTokenAuthenticationFilter(ScimTokenService scimTokenService, RealmService realmService) {
		this.scimTokenService = scimTokenService;
		this.realmService = realmService;
	}

	@Override
	protected void doFilterInternal(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain filterChain
	) throws ServletException, IOException {
		Realm realm = resolveRealm(request);
		if (realm == null || !realm.enabled()) {
			ScimErrorResponseWriter.writeError(
					response,
					HttpServletResponse.SC_NOT_FOUND,
					null,
					"Realm not found."
			);
			return;
		}

		String rawToken = extractBearerToken(request);
		if (rawToken == null) {
			ScimErrorResponseWriter.writeError(
					response,
					HttpServletResponse.SC_UNAUTHORIZED,
					null,
					"Authentication is required to access this SCIM resource."
			);
			return;
		}

		Optional<ScimPrincipal> principalOpt = this.scimTokenService.authenticate(realm.id(), rawToken);
		if (principalOpt.isEmpty()) {
			ScimErrorResponseWriter.writeError(
					response,
					HttpServletResponse.SC_UNAUTHORIZED,
					null,
					UNAUTHORIZED_DETAIL
			);
			return;
		}

		SecurityContext context = SecurityContextHolder.createEmptyContext();
		context.setAuthentication(new ScimAuthenticationToken(principalOpt.get()));
		SecurityContextHolder.setContext(context);
		try {
			filterChain.doFilter(request, response);
		}
		finally {
			SecurityContextHolder.clearContext();
		}
	}

	private @Nullable Realm resolveRealm(HttpServletRequest request) {
		Optional<Realm> fromContext = RealmContext.currentOptional();
		if (fromContext.isPresent()) {
			return fromContext.get();
		}
		String uri = request.getRequestURI();
		String contextPath = request.getContextPath();
		String path = (contextPath != null && !contextPath.isEmpty() && uri.startsWith(contextPath))
				? uri.substring(contextPath.length())
				: uri;
		if (!path.startsWith(REALMS_PREFIX)) {
			return null;
		}
		String remainder = path.substring(REALMS_PREFIX.length());
		int slashIdx = remainder.indexOf('/');
		String slug = slashIdx >= 0 ? remainder.substring(0, slashIdx) : remainder;
		if (slug.isBlank()) {
			return null;
		}
		return this.realmService.findByName(slug).orElse(null);
	}

	private static @Nullable String extractBearerToken(HttpServletRequest request) {
		String header = request.getHeader(HttpHeaders.AUTHORIZATION);
		if (header == null || header.length() <= BEARER_PREFIX.length()) {
			return null;
		}
		if (!header.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length())) {
			return null;
		}
		String token = header.substring(BEARER_PREFIX.length()).trim();
		if (token.isEmpty() || containsWhitespace(token)) {
			return null;
		}
		return token;
	}

	private static boolean containsWhitespace(String value) {
		for (int i = 0; i < value.length(); i++) {
			if (Character.isWhitespace(value.charAt(i))) {
				return true;
			}
		}
		return false;
	}

}
