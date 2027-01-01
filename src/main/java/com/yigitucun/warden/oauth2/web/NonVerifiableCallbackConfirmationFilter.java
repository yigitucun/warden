package com.yigitucun.warden.oauth2.web;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.yigitucun.warden.client.application.NonVerifiableCallbackUriDetector;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UriComponents;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * Intercepts authenticated {@code GET /realms/{realm}/oauth2/authorize} requests targeting
 * non-verifiable callback URIs ({@code localhost}, {@code 127.0.0.1}, {@code [::1]},
 * {@code *.local}, or custom URI schemes) when the effective policy (client override or
 * realm default) is enabled, redirecting the user through a CSRF-protected confirmation
 * screen before an authorization code is issued.
 */
public class NonVerifiableCallbackConfirmationFilter extends OncePerRequestFilter {

	public static final String PENDING_CONFIRMATIONS_ATTR =
			NonVerifiableCallbackConfirmationFilter.class.getName() + ".PENDING";
	public static final String APPROVED_CONFIRMATIONS_ATTR =
			NonVerifiableCallbackConfirmationFilter.class.getName() + ".APPROVED";

	private static final Duration CONFIRMATION_TTL = Duration.ofMinutes(10);
	private static final int MAX_PENDING_ENTRIES = 8;
	private static final int MAX_REDIRECT_URI_LENGTH = 2048;
	private static final Set<String> FORBIDDEN_SCHEMES = Set.of(
			"javascript", "data", "vbscript", "file", "blob", "about"
	);

	private final OAuth2ClientService clientService;
	private final Clock clock;
	private final SecureRandom secureRandom = new SecureRandom();

	public NonVerifiableCallbackConfirmationFilter(OAuth2ClientService clientService) {
		this(clientService, Clock.systemUTC());
	}

	public NonVerifiableCallbackConfirmationFilter(OAuth2ClientService clientService, Clock clock) {
		this.clientService = clientService;
		this.clock = clock;
	}

	@Override
	protected void doFilterInternal(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain filterChain
	) throws ServletException, IOException {
		if (!"GET".equalsIgnoreCase(request.getMethod())) {
			filterChain.doFilter(request, response);
			return;
		}
		String path = request.getRequestURI().substring(request.getContextPath().length());
		if (!path.endsWith("/oauth2/authorize")) {
			filterChain.doFilter(request, response);
			return;
		}

		Realm realm = RealmContext.currentOptional().orElse(null);
		if (realm == null) {
			filterChain.doFilter(request, response);
			return;
		}

		Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
		if (authentication == null
				|| !authentication.isAuthenticated()
				|| !(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			filterChain.doFilter(request, response);
			return;
		}
		if (!realm.id().equals(userDetails.getRealmId())) {
			SecurityContextHolder.clearContext();
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login");
			return;
		}

		String clientId = getSingleNonBlankParameter(request, OAuth2ParameterNames.CLIENT_ID);
		if (clientId == null) {
			filterChain.doFilter(request, response);
			return;
		}

		OAuth2Client client = this.clientService.findByClientId(realm.id(), clientId.trim())
				.filter(OAuth2Client::enabled)
				.orElse(null);
		if (client == null) {
			filterChain.doFilter(request, response);
			return;
		}

		String[] redirectUriValues = request.getParameterValues(OAuth2ParameterNames.REDIRECT_URI);
		if (redirectUriValues != null && redirectUriValues.length != 1) {
			filterChain.doFilter(request, response);
			return;
		}
		String requestedRedirectUri = redirectUriValues != null ? redirectUriValues[0] : null;
		String effectiveRedirectUri = resolveEffectiveRedirectUri(client, requestedRedirectUri);
		if (effectiveRedirectUri == null) {
			filterChain.doFilter(request, response);
			return;
		}

		if (!NonVerifiableCallbackUriDetector.isConfirmationRequired(
				realm.requireNonVerifiableCallbackConfirmation(),
				client.nonVerifiableCallbackOverride(),
				effectiveRedirectUri)) {
			filterChain.doFilter(request, response);
			return;
		}

		Instant now = Instant.now(this.clock);
		String queryString = request.getQueryString() != null ? request.getQueryString() : "";
		HttpSession session = request.getSession(true);

		if (consumeMatchingApproval(session, realm.id(), client.clientId(), effectiveRedirectUri, queryString, now)) {
			filterChain.doFilter(request, response);
			return;
		}

		String state = getSingleNonBlankParameter(request, OAuth2ParameterNames.STATE);
		if (hasPromptNone(request)) {
			String errorRedirect = buildErrorRedirect(
					effectiveRedirectUri,
					"interaction_required",
					state
			);
			response.sendRedirect(errorRedirect);
			return;
		}

		String token = generateToken();
		PendingCallbackConfirmation pending = new PendingCallbackConfirmation(
				token,
				realm.id(),
				realm.name(),
				client.clientId(),
				client.clientName(),
				client.applicationType().name(),
				effectiveRedirectUri,
				state,
				queryString,
				now.plus(CONFIRMATION_TTL)
		);
		storePending(session, pending, now);

		String confirmationUrl = request.getContextPath()
				+ "/realms/" + realm.name()
				+ "/oauth2/callback-confirmation?token=" + token;
		response.sendRedirect(confirmationUrl);
	}

	static @Nullable String resolveEffectiveRedirectUri(OAuth2Client client, @Nullable String requestedRedirectUri) {
		if (!StringUtils.hasText(requestedRedirectUri)) {
			if (client.redirectUris().size() == 1) {
				String onlyRegistered = client.redirectUris().getFirst();
				return isSafeCallbackRedirectUri(onlyRegistered) ? onlyRegistered : null;
			}
			return null;
		}
		String trimmed = requestedRedirectUri.trim();
		if (!isSafeCallbackRedirectUri(trimmed)) {
			return null;
		}
		for (String registered : client.redirectUris()) {
			if (registered != null && registered.equals(trimmed) && isSafeCallbackRedirectUri(registered)) {
				return registered;
			}
		}
		UriComponents requested;
		try {
			requested = UriComponentsBuilder.fromUriString(trimmed).build();
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
		String requestedScheme = requested.getScheme();
		if (requestedScheme == null
				|| (!"http".equalsIgnoreCase(requestedScheme) && !"https".equalsIgnoreCase(requestedScheme))
				|| requested.getUserInfo() != null
				|| requested.getFragment() != null
				|| !isLoopbackHost(requested.getHost())) {
			return null;
		}
		int requestedPort = requested.getPort();
		if (requestedPort != -1 && (requestedPort < 1 || requestedPort > 65535)) {
			return null;
		}
		for (String registered : client.redirectUris()) {
			if (!isSafeCallbackRedirectUri(registered)) {
				continue;
			}
			try {
				UriComponents registeredComponents = UriComponentsBuilder.fromUriString(registered).build();
				if (registeredComponents.getScheme() == null
						|| !registeredComponents.getScheme().equalsIgnoreCase(requestedScheme)
						|| registeredComponents.getUserInfo() != null
						|| registeredComponents.getFragment() != null
						|| !isLoopbackHost(registeredComponents.getHost())) {
					continue;
				}
				UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(registered);
				builder.port(requestedPort >= 1 ? requestedPort : null);
				String reconstructed = builder.build().toUriString();
				if (reconstructed.equals(trimmed) && isSafeCallbackRedirectUri(reconstructed)) {
					return reconstructed;
				}
			}
			catch (IllegalArgumentException ignored) {
				// Skip non-standard custom URIs during loopback port comparison
			}
		}
		return null;
	}

	static boolean isSafeCallbackRedirectUri(@Nullable String candidate) {
		if (candidate == null || candidate.isBlank() || candidate.length() > MAX_REDIRECT_URI_LENGTH) {
			return false;
		}
		if (candidate.startsWith("//") || candidate.contains("\\")) {
			return false;
		}
		for (int i = 0; i < candidate.length(); i++) {
			char ch = candidate.charAt(i);
			if (ch < 0x20 || ch == 0x7F || Character.isWhitespace(ch)) {
				return false;
			}
		}
		URI uri;
		try {
			uri = URI.create(candidate);
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
		String scheme = uri.getScheme();
		if (scheme == null || scheme.isBlank()) {
			return false;
		}
		String lowerScheme = scheme.toLowerCase(Locale.ROOT);
		if (FORBIDDEN_SCHEMES.contains(lowerScheme)) {
			return false;
		}
		if ("http".equals(lowerScheme) || "https".equals(lowerScheme)) {
			if (uri.getHost() == null || uri.getHost().isBlank() || uri.getRawUserInfo() != null) {
				return false;
			}
		}
		return true;
	}

	private static @Nullable String getSingleNonBlankParameter(HttpServletRequest request, String name) {
		String[] values = request.getParameterValues(name);
		if (values == null || values.length != 1 || !StringUtils.hasText(values[0])) {
			return null;
		}
		return values[0];
	}

	private static boolean hasPromptNone(HttpServletRequest request) {
		String[] values = request.getParameterValues("prompt");
		if (values == null || values.length != 1 || !StringUtils.hasText(values[0])) {
			return false;
		}
		for (String token : values[0].trim().split("\\s+")) {
			if ("none".equals(token)) {
				return true;
			}
		}
		return false;
	}

	private static boolean isLoopbackHost(String host) {
		if (host == null) {
			return false;
		}
		return "localhost".equalsIgnoreCase(host)
				|| "127.0.0.1".equals(host)
				|| "[::1]".equals(host)
				|| "::1".equals(host);
	}

	@SuppressWarnings("unchecked")
	private static boolean consumeMatchingApproval(
			HttpSession session,
			java.util.UUID realmId,
			String clientId,
			String redirectUri,
			String queryString,
			Instant now
	) {
		Object raw = session.getAttribute(APPROVED_CONFIRMATIONS_ATTR);
		if (!(raw instanceof Map<?, ?> mapObj)) {
			return false;
		}
		Map<String, ApprovedCallbackConfirmation> approvals = (Map<String, ApprovedCallbackConfirmation>) mapObj;
		boolean matched = false;
		Iterator<Map.Entry<String, ApprovedCallbackConfirmation>> it = approvals.entrySet().iterator();
		while (it.hasNext()) {
			Map.Entry<String, ApprovedCallbackConfirmation> entry = it.next();
			ApprovedCallbackConfirmation approval = entry.getValue();
			if (approval == null || !now.isBefore(approval.expiresAt())) {
				it.remove();
			}
			else if (!matched && approval.matches(realmId, clientId, redirectUri, queryString, now)) {
				it.remove();
				matched = true;
			}
		}
		session.setAttribute(APPROVED_CONFIRMATIONS_ATTR, approvals);
		return matched;
	}

	@SuppressWarnings("unchecked")
	private static void storePending(HttpSession session, PendingCallbackConfirmation pending, Instant now) {
		Object raw = session.getAttribute(PENDING_CONFIRMATIONS_ATTR);
		Map<String, PendingCallbackConfirmation> pendingMap = raw instanceof Map<?, ?> existing
				? new LinkedHashMap<>((Map<String, PendingCallbackConfirmation>) existing)
				: new LinkedHashMap<>();
		pendingMap.values().removeIf(entry -> entry == null || entry.isExpired(now));
		while (pendingMap.size() >= MAX_PENDING_ENTRIES) {
			Iterator<String> it = pendingMap.keySet().iterator();
			if (it.hasNext()) {
				it.next();
				it.remove();
			}
		}
		pendingMap.put(pending.token(), pending);
		session.setAttribute(PENDING_CONFIRMATIONS_ATTR, pendingMap);
	}

	static String buildErrorRedirect(String redirectUri, String errorCode, @Nullable String state) {
		String base = redirectUri;
		String fragment = null;
		int hashIdx = redirectUri.indexOf('#');
		if (hashIdx >= 0) {
			base = redirectUri.substring(0, hashIdx);
			fragment = redirectUri.substring(hashIdx);
		}
		char separator = base.indexOf('?') >= 0 ? '&' : '?';
		StringBuilder sb = new StringBuilder(base)
				.append(separator + "error=" + percentEncode(errorCode));
		if (StringUtils.hasText(state)) {
			sb.append("&state=" + percentEncode(state));
		}
		if (fragment != null) {
			sb.append(fragment);
		}
		return sb.toString();
	}

	private static String percentEncode(String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
	}

	private String generateToken() {
		byte[] bytes = new byte[32];
		this.secureRandom.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

}
