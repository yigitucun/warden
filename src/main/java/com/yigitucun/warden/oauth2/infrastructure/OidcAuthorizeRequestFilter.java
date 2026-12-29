package com.yigitucun.warden.oauth2.infrastructure;

import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.application.LoginCompletionService;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Enforces OpenID Connect Core 1.0 and RFC 6749 authorization endpoint semantics prior to
 * Spring Authorization Server's {@code OAuth2AuthorizationEndpointFilter}:
 * <ul>
 *   <li>Explicit rejection of unsupported {@code request} and {@code request_uri} parameters</li>
 *   <li>RFC 6749 §4.1.2.1 redirect on missing {@code response_type} when {@code client_id} &amp; {@code redirect_uri} are valid</li>
 *   <li>OIDC Core §3.1.2.1 / §3.1.2.6 {@code prompt=none} ({@code login_required}, {@code consent_required}, {@code invalid_request})</li>
 *   <li>OIDC Core §3.1.2.1 {@code prompt=login} and {@code max_age} re-authentication without infinite loops</li>
 * </ul>
 */
final class OidcAuthorizeRequestFilter extends OncePerRequestFilter {

	private static final String AUTHORIZE_SUFFIX = "/oauth2/authorize";
	private static final String PARAM_REQUEST = "request";
	private static final String PARAM_REQUEST_URI = "request_uri";
	private static final String PARAM_PROMPT = "prompt";
	private static final String PARAM_MAX_AGE = "max_age";

	private static final String ERROR_REQUEST_NOT_SUPPORTED = "request_not_supported";
	private static final String ERROR_REQUEST_URI_NOT_SUPPORTED = "request_uri_not_supported";
	private static final String ERROR_LOGIN_REQUIRED = "login_required";
	private static final String ERROR_CONSENT_REQUIRED = "consent_required";

	private final OAuth2ClientService clientService;
	private final OAuth2AuthorizationConsentService authorizationConsentService;
	private final OAuth2AuthorizationErrorRedirector errorRedirector;
	private final RequestCache requestCache;
	private final Clock clock;

	OidcAuthorizeRequestFilter(
			OAuth2ClientService clientService,
			OAuth2AuthorizationConsentService authorizationConsentService,
			OAuth2AuthorizationErrorRedirector errorRedirector,
			RequestCache requestCache
	) {
		this(clientService, authorizationConsentService, errorRedirector, requestCache, Clock.systemUTC());
	}

	OidcAuthorizeRequestFilter(
			OAuth2ClientService clientService,
			OAuth2AuthorizationConsentService authorizationConsentService,
			OAuth2AuthorizationErrorRedirector errorRedirector,
			RequestCache requestCache,
			Clock clock
	) {
		this.clientService = clientService;
		this.authorizationConsentService = authorizationConsentService;
		this.errorRedirector = errorRedirector;
		this.requestCache = requestCache;
		this.clock = clock;
	}

	@Override
	protected boolean shouldNotFilter(HttpServletRequest request) {
		if (!"GET".equalsIgnoreCase(request.getMethod()) && !"POST".equalsIgnoreCase(request.getMethod())) {
			return true;
		}
		String path = request.getRequestURI().substring(request.getContextPath().length());
		return !path.endsWith(AUTHORIZE_SUFFIX);
	}

	@Override
	protected void doFilterInternal(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain filterChain
	) throws ServletException, IOException {
		Realm realm = RealmContext.currentOptional().orElse(null);
		if (realm == null) {
			filterChain.doFilter(request, response);
			return;
		}

		// Consent approval form submissions POST to /oauth2/authorize with client_id + state + scope (no response_type/redirect_uri).
		if (isConsentSubmission(request)) {
			filterChain.doFilter(request, response);
			return;
		}

		// 1. Explicit rejection of unsupported request / request_uri parameters (OIDC Core §6.1 / §3.1.2.6)
		if (request.getParameterValues(PARAM_REQUEST) != null) {
			this.errorRedirector.sendError(
					request,
					response,
					ERROR_REQUEST_NOT_SUPPORTED,
					"The request parameter is not supported"
			);
			return;
		}
		if (request.getParameterValues(PARAM_REQUEST_URI) != null) {
			this.errorRedirector.sendError(
					request,
					response,
					ERROR_REQUEST_URI_NOT_SUPPORTED,
					"The request_uri parameter is not supported"
			);
			return;
		}

		// 2. Missing or blank response_type -> invalid_request via safe redirect (RFC 6749 §4.1.2.1)
		String[] responseTypeValues = request.getParameterValues(OAuth2ParameterNames.RESPONSE_TYPE);
		if (responseTypeValues == null || responseTypeValues.length != 1 || !StringUtils.hasText(responseTypeValues[0])) {
			this.errorRedirector.sendError(
					request,
					response,
					OAuth2ErrorCodes.INVALID_REQUEST,
					"Missing required parameter: response_type"
			);
			return;
		}

		// 3. Parse and validate prompt parameter
		String[] promptValues = request.getParameterValues(PARAM_PROMPT);
		if (promptValues != null && promptValues.length > 1) {
			this.errorRedirector.sendError(
					request,
					response,
					OAuth2ErrorCodes.INVALID_REQUEST,
					"Duplicate parameter: prompt"
			);
			return;
		}
		Set<String> promptTokens = parseSpaceDelimited(promptValues != null ? promptValues[0] : null);
		boolean promptNone = promptTokens.contains("none");
		boolean promptLogin = promptTokens.contains("login");
		if (promptNone && promptTokens.size() > 1) {
			this.errorRedirector.sendError(
					request,
					response,
					OAuth2ErrorCodes.INVALID_REQUEST,
					"prompt=none cannot be combined with other prompt values"
			);
			return;
		}

		// 4. Parse and validate max_age parameter
		String[] maxAgeValues = request.getParameterValues(PARAM_MAX_AGE);
		Long maxAgeSeconds = null;
		if (maxAgeValues != null) {
			if (maxAgeValues.length != 1) {
				this.errorRedirector.sendError(
						request,
						response,
						OAuth2ErrorCodes.INVALID_REQUEST,
						"Invalid parameter: max_age"
				);
				return;
			}
			maxAgeSeconds = parseNonNegativeLong(maxAgeValues[0]);
			if (maxAgeSeconds == null) {
				this.errorRedirector.sendError(
						request,
						response,
						OAuth2ErrorCodes.INVALID_REQUEST,
						"Invalid parameter: max_age"
				);
				return;
			}
		}

		WardenUserDetails currentUser = resolveAuthenticatedUserForRealm(realm);
		HttpSession session = request.getSession(false);
		Instant authTime = extractAuthTime(session);
		Instant now = Instant.now(this.clock);

		// 5. Handle prompt=none (OIDC Core §3.1.2.1 / §3.1.2.6)
		if (promptNone) {
			if (currentUser == null) {
				this.errorRedirector.sendError(
						request,
						response,
						ERROR_LOGIN_REQUIRED,
						"End-User authentication is required"
				);
				return;
			}
			if (maxAgeSeconds != null && isMaxAgeExceeded(authTime, now, maxAgeSeconds)) {
				this.errorRedirector.sendError(
						request,
						response,
						ERROR_LOGIN_REQUIRED,
						"End-User re-authentication is required"
				);
				return;
			}
			if (isConsentRequired(realm, currentUser.getUsername(), request)) {
				this.errorRedirector.sendError(
						request,
						response,
						ERROR_CONSENT_REQUIRED,
						"End-User consent is required"
				);
				return;
			}
			filterChain.doFilter(request, response);
			return;
		}

		// 6. Handle prompt=login and max_age forced re-authentication (OIDC Core §3.1.2.1)
		boolean maxAgeRequiresReauth = maxAgeSeconds != null
				&& (currentUser == null || isMaxAgeExceeded(authTime, now, maxAgeSeconds));
		if (promptLogin || maxAgeRequiresReauth) {
			String requestKey = computeReauthRequestKey(realm.id(), request);
			if (currentUser != null
					&& session != null
					&& requestKey.equals(session.getAttribute(LoginCompletionService.OIDC_REAUTH_SATISFIED_SESSION_ATTRIBUTE))) {
				session.removeAttribute(LoginCompletionService.OIDC_REAUTH_SATISFIED_SESSION_ATTRIBUTE);
				filterChain.doFilter(request, response);
				return;
			}
			HttpSession activeSession = request.getSession(true);
			activeSession.setAttribute(LoginCompletionService.OIDC_REAUTH_PENDING_SESSION_ATTRIBUTE, requestKey);
			activeSession.removeAttribute(LoginCompletionService.OIDC_REAUTH_SATISFIED_SESSION_ATTRIBUTE);
			if ("GET".equalsIgnoreCase(request.getMethod())) {
				this.requestCache.saveRequest(request, response);
			}
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login");
			return;
		}

		filterChain.doFilter(request, response);
	}

	private boolean isConsentRequired(Realm realm, String principalName, HttpServletRequest request) {
		String clientId = OAuth2AuthorizationErrorRedirector.getSingleNonBlankParameter(
				request, OAuth2ParameterNames.CLIENT_ID);
		if (clientId == null) {
			return false;
		}
		OAuth2Client client = this.clientService.findByClientId(realm.id(), clientId.trim())
				.filter(OAuth2Client::enabled)
				.orElse(null);
		if (client == null || !client.requireConsent()) {
			return false;
		}
		Set<String> requestedScopes = parseSpaceDelimited(request.getParameter(OAuth2ParameterNames.SCOPE));
		requestedScopes.remove(OidcScopes.OPENID);
		if (requestedScopes.isEmpty()) {
			return false;
		}
		OAuth2AuthorizationConsent existingConsent = this.authorizationConsentService.findById(
				client.id().toString(), principalName);
		Set<String> grantedScopes = existingConsent != null ? existingConsent.getScopes() : Set.of();
		for (String scope : requestedScopes) {
			if (!grantedScopes.contains(scope)) {
				return true;
			}
		}
		return false;
	}

	private static boolean isConsentSubmission(HttpServletRequest request) {
		return "POST".equalsIgnoreCase(request.getMethod())
				&& request.getParameterValues(OAuth2ParameterNames.REDIRECT_URI) == null
				&& request.getParameterValues(OAuth2ParameterNames.RESPONSE_TYPE) == null;
	}

	private static @Nullable WardenUserDetails resolveAuthenticatedUserForRealm(Realm realm) {
		Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
		if (authentication == null || !authentication.isAuthenticated()) {
			return null;
		}
		if (authentication.getPrincipal() instanceof WardenUserDetails userDetails
				&& realm.id().equals(userDetails.getRealmId())) {
			return userDetails;
		}
		return null;
	}

	private static @Nullable Instant extractAuthTime(@Nullable HttpSession session) {
		if (session == null) {
			return null;
		}
		Object value = session.getAttribute(LoginCompletionService.AUTH_TIME_SESSION_ATTRIBUTE);
		if (value instanceof Instant instant) {
			return instant;
		}
		if (value instanceof Number number) {
			return Instant.ofEpochSecond(number.longValue());
		}
		return null;
	}

	private static boolean isMaxAgeExceeded(@Nullable Instant authTime, Instant now, long maxAgeSeconds) {
		if (maxAgeSeconds == 0L || authTime == null) {
			return true;
		}
		return now.isAfter(authTime.plusSeconds(maxAgeSeconds));
	}

	private static Set<String> parseSpaceDelimited(@Nullable String raw) {
		Set<String> tokens = new LinkedHashSet<>();
		if (!StringUtils.hasText(raw)) {
			return tokens;
		}
		for (String token : raw.trim().split("\\s+")) {
			if (!token.isEmpty()) {
				tokens.add(token);
			}
		}
		return tokens;
	}

	private static @Nullable Long parseNonNegativeLong(@Nullable String raw) {
		if (!StringUtils.hasText(raw)) {
			return null;
		}
		String trimmed = raw.trim();
		for (int i = 0; i < trimmed.length(); i++) {
			char c = trimmed.charAt(i);
			if (c < '0' || c > '9') {
				return null;
			}
		}
		try {
			return Long.parseLong(trimmed);
		}
		catch (NumberFormatException ex) {
			return null;
		}
	}

	private static String computeReauthRequestKey(UUID realmId, HttpServletRequest request) {
		StringBuilder payload = new StringBuilder();
		payload.append(realmId).append('|').append(request.getRequestURI());
		Map<String, String[]> sortedParams = new TreeMap<>(request.getParameterMap());
		for (Map.Entry<String, String[]> entry : sortedParams.entrySet()) {
			if ("continue".equals(entry.getKey())) {
				continue;
			}
			String[] values = entry.getValue();
			if (values == null) {
				continue;
			}
			String[] sortedValues = values.clone();
			Arrays.sort(sortedValues);
			for (String value : sortedValues) {
				payload.append('|').append(entry.getKey()).append('=').append(value);
			}
		}
		return WardenOAuth2AuthorizationService.sha256Hex(payload.toString());
	}

	static boolean isPromptNoneRequest(HttpServletRequest request) {
		String path = request.getRequestURI().substring(request.getContextPath().length());
		if (!path.endsWith(AUTHORIZE_SUFFIX)) {
			return false;
		}
		String[] promptValues = request.getParameterValues(PARAM_PROMPT);
		if (promptValues == null || promptValues.length != 1) {
			return false;
		}
		return parseSpaceDelimited(promptValues[0]).contains("none");
	}

}
