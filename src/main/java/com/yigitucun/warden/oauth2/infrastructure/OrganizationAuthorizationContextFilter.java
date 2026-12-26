package com.yigitucun.warden.oauth2.infrastructure;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.Map;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService;
import com.yigitucun.warden.organization.domain.PendingOrganizationAuthContext;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Bridges {@link PendingOrganizationAuthContext} into Spring Authorization Server's
 * {@code GET /realms/{realm}/oauth2/authorize} flow and redirects authenticated users
 * to organization discovery when a {@code BUSINESS_USERS} client lacks an organization context.
 */
final class OrganizationAuthorizationContextFilter extends OncePerRequestFilter {

	private static final String AUTHORIZE_SUFFIX = "/oauth2/authorize";
	private static final String PROMPT_PARAMETER = "prompt";

	private final OAuth2ClientService clientService;
	private final OrganizationAuthContextService organizationAuthContextService;
	private final RequestCache requestCache;

	OrganizationAuthorizationContextFilter(
			OAuth2ClientService clientService,
			OrganizationAuthContextService organizationAuthContextService,
			RequestCache requestCache
	) {
		this.clientService = clientService;
		this.organizationAuthContextService = organizationAuthContextService;
		this.requestCache = requestCache;
	}

	@Override
	protected boolean shouldNotFilter(HttpServletRequest request) {
		if (!"GET".equalsIgnoreCase(request.getMethod())) {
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
		String clientId = request.getParameter(OAuth2ParameterNames.CLIENT_ID);
		if (clientId == null || clientId.isBlank()) {
			filterChain.doFilter(request, response);
			return;
		}
		OAuth2Client client = this.clientService.findByClientId(realm.id(), clientId.trim())
				.filter(OAuth2Client::enabled)
				.orElse(null);
		if (client == null || client.loginExperience() == ClientLoginExperience.INDIVIDUALS) {
			filterChain.doFilter(request, response);
			return;
		}
		if (OrganizationParameterSupport.hasOrganizationParameter(request)) {
			filterChain.doFilter(request, response);
			return;
		}

		PendingOrganizationAuthContext pending =
				this.organizationAuthContextService.getPendingContext(request, realm.id(), client.clientId());
		if (pending != null) {
			HttpServletRequest wrapped = new OrganizationParameterRequestWrapper(request, pending.organizationPublicId());
			filterChain.doFilter(wrapped, response);
			return;
		}

		if (client.loginExperience() == ClientLoginExperience.BUSINESS_USERS
				&& !isPromptNone(request)
				&& isAuthenticatedForRealm(realm)) {
			this.requestCache.saveRequest(request, response);
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login/organization");
			return;
		}

		filterChain.doFilter(request, response);
	}

	private static boolean isPromptNone(HttpServletRequest request) {
		String prompt = request.getParameter(PROMPT_PARAMETER);
		if (prompt == null || prompt.isBlank()) {
			return false;
		}
		for (String token : prompt.trim().split("\\s+")) {
			if ("none".equals(token)) {
				return true;
			}
		}
		return false;
	}

	private static boolean isAuthenticatedForRealm(Realm realm) {
		Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
		if (authentication == null || !authentication.isAuthenticated()) {
			return false;
		}
		return authentication.getPrincipal() instanceof WardenUserDetails userDetails
				&& realm.id().equals(userDetails.getRealmId());
	}

	private static final class OrganizationParameterRequestWrapper extends HttpServletRequestWrapper {

		private final String organizationPublicId;
		private final Map<String, String[]> parameterMap;

		OrganizationParameterRequestWrapper(HttpServletRequest request, String organizationPublicId) {
			super(request);
			this.organizationPublicId = organizationPublicId;
			Map<String, String[]> copy = new LinkedHashMap<>(request.getParameterMap());
			copy.put(OrganizationParameterSupport.ORGANIZATION_PARAMETER, new String[] { organizationPublicId });
			this.parameterMap = Collections.unmodifiableMap(copy);
		}

		@Override
		public String getQueryString() {
			String encoded = URLEncoder.encode(this.organizationPublicId, StandardCharsets.UTF_8);
			String baseQuery = super.getQueryString();
			if (baseQuery == null || baseQuery.isBlank()) {
				return OrganizationParameterSupport.ORGANIZATION_PARAMETER + "=" + encoded;
			}
			return baseQuery + "&" + OrganizationParameterSupport.ORGANIZATION_PARAMETER + "=" + encoded;
		}

		@Override
		public String getParameter(String name) {
			if (OrganizationParameterSupport.ORGANIZATION_PARAMETER.equals(name)) {
				return this.organizationPublicId;
			}
			return super.getParameter(name);
		}

		@Override
		public String[] getParameterValues(String name) {
			if (OrganizationParameterSupport.ORGANIZATION_PARAMETER.equals(name)) {
				return new String[] { this.organizationPublicId };
			}
			return super.getParameterValues(name);
		}

		@Override
		public Map<String, String[]> getParameterMap() {
			return this.parameterMap;
		}

		@Override
		public Enumeration<String> getParameterNames() {
			return Collections.enumeration(this.parameterMap.keySet());
		}

	}

}
