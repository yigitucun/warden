package com.yigitucun.warden.oauth2.web;

import java.io.IOException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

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

		String clientId = request.getParameter(OAuth2ParameterNames.CLIENT_ID);
		if (!StringUtils.hasText(clientId)) {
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

		String requestedRedirectUri = request.getParameter(OAuth2ParameterNames.REDIRECT_URI);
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

		String prompt = request.getParameter("prompt");
		if (StringUtils.hasText(prompt) && ("none".equals(prompt.trim()) || prompt.contains(" none") || prompt.contains("none "))) {
			String errorRedirect = buildErrorRedirect(
					effectiveRedirectUri,
					"interaction_required",
					request.getParameter(OAuth2ParameterNames.STATE)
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
				request.getParameter(OAuth2ParameterNames.STATE),
				queryString,
				now.plus(CONFIRMATION_TTL)
		);
		storePending(session, pending, now);

		String confirmationUrl = request.getContextPath()
				+ "/realms/" + realm.name()
				+ "/oauth2/callback-confirmation?token=" + token;
		response.sendRedirect(confirmationUrl);
	}

	private static String resolveEffectiveRedirectUri(OAuth2Client client, String requestedRedirectUri) {
		if (!StringUtils.hasText(requestedRedirectUri)) {
			return client.redirectUris().size() == 1 ? client.redirectUris().getFirst() : null;
		}
		String trimmed = requestedRedirectUri.trim();
		if (client.redirectUris().contains(trimmed)) {
			return trimmed;
		}
		UriComponents requested;
		try {
			requested = UriComponentsBuilder.fromUriString(trimmed).build();
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
		if (requested.getFragment() != null || !isLoopbackHost(requested.getHost())) {
			return null;
		}
		for (String registered : client.redirectUris()) {
			try {
				UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(registered);
				builder.port(requested.getPort());
				if (builder.build().toString().equals(requested.toString())) {
					return trimmed;
				}
			}
			catch (IllegalArgumentException ignored) {
				// Skip non-standard custom URIs during loopback port comparison
			}
		}
		return null;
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

	static String buildErrorRedirect(String redirectUri, String errorCode, String state) {
		String separator = redirectUri.contains("?") ? "&" : "?";
		StringBuilder sb = new StringBuilder(redirectUri)
				.append(separator)
				.append("error=")
				.append(errorCode);
		if (StringUtils.hasText(state)) {
			sb.append("&state=").append(java.net.URLEncoder.encode(state, java.nio.charset.StandardCharsets.UTF_8));
		}
		return sb.toString();
	}

	private String generateToken() {
		byte[] bytes = new byte[32];
		this.secureRandom.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

}
