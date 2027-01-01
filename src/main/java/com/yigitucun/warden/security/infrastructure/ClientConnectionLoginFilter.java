package com.yigitucun.warden.security.infrastructure;

import java.io.IOException;
import java.util.Optional;

import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.application.ClientKeyResolver;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.EffectiveClientConnections;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService.ResolvedOrganizationAuthContext;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.context.support.WebApplicationContextUtils;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Enforces per-client and per-organization password login rules on {@code POST /realms/{realm}/login}
 * after CSRF validation and before Turnstile or Argon2 credential verification.
 *
 * <p>Direct (non-OAuth2, non-organization) logins pass through unaffected.
 */
public class ClientConnectionLoginFilter extends OncePerRequestFilter {

	private static final String REALMS_PREFIX = "/realms/";
	private static final String LOGIN_SUFFIX = "/login";

	private final ClientConnectionService clientConnectionService;
	private final AuditLogService auditLogService;
	private final SecurityEventRecorder securityEventRecorder;
	private volatile @Nullable OrganizationAuthContextService organizationAuthContextService;
	private volatile @Nullable OrganizationLookup organizationLookup;
	private volatile boolean orgBeansResolved;

	public ClientConnectionLoginFilter(
			ClientConnectionService clientConnectionService,
			AuditLogService auditLogService,
			SecurityEventRecorder securityEventRecorder
	) {
		this(clientConnectionService, auditLogService, securityEventRecorder, null, null);
	}

	public ClientConnectionLoginFilter(
			ClientConnectionService clientConnectionService,
			AuditLogService auditLogService,
			SecurityEventRecorder securityEventRecorder,
			@Nullable OrganizationAuthContextService organizationAuthContextService,
			@Nullable OrganizationLookup organizationLookup
	) {
		this.clientConnectionService = clientConnectionService;
		this.auditLogService = auditLogService;
		this.securityEventRecorder = securityEventRecorder;
		this.organizationAuthContextService = organizationAuthContextService;
		this.organizationLookup = organizationLookup;
		this.orgBeansResolved = organizationAuthContextService != null && organizationLookup != null;
	}

	@Override
	protected boolean shouldNotFilter(HttpServletRequest request) {
		if (!"POST".equalsIgnoreCase(request.getMethod())) {
			return true;
		}
		String uri = request.getRequestURI();
		String contextPath = request.getContextPath();
		String rawPath = (contextPath != null && !contextPath.isEmpty() && uri.startsWith(contextPath))
				? uri.substring(contextPath.length())
				: uri;
		String path = ClientKeyResolver.normalizePathForMatching(rawPath);
		if (!path.startsWith(REALMS_PREFIX) || !path.endsWith(LOGIN_SUFFIX)) {
			return true;
		}
		String realmSegment = path.substring(REALMS_PREFIX.length(), path.length() - LOGIN_SUFFIX.length());
		return realmSegment.isEmpty() || realmSegment.indexOf('/') >= 0;
	}

	@Override
	protected void doFilterInternal(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain filterChain
	) throws ServletException, IOException {
		Optional<Realm> realmOpt = RealmContext.currentOptional();
		if (realmOpt.isEmpty()) {
			filterChain.doFilter(request, response);
			return;
		}
		ensureOrganizationBeansResolved(request);
		Realm realm = realmOpt.get();
		String pendingClientId = ClientKeyResolver.resolvePendingOAuth2ClientId(request, realm.name());
		ResolvedOrganizationAuthContext orgContext = this.organizationAuthContextService != null
				? this.organizationAuthContextService.resolveForClient(realm, request, pendingClientId)
				: null;

		if (pendingClientId == null
				&& (orgContext == null || orgContext.status() == ResolvedOrganizationAuthContext.Status.NONE)) {
			filterChain.doFilter(request, response);
			return;
		}

		if (orgContext != null && (orgContext.isDenied() || orgContext.requiresDiscovery())) {
			this.auditLogService.record(
					realm.id(),
					null,
					null,
					AuditAction.LOGIN_FAILURE,
					"ORGANIZATION",
					pendingClientId,
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					"reason=organization_access_denied, method=password"
			);
			response.sendRedirect(
					request.getContextPath() + "/realms/" + realm.name() + "/login?error=organization");
			return;
		}

		EffectiveClientConnections policy =
				this.clientConnectionService.resolveEffectivePolicy(realm, pendingClientId);
		if (orgContext != null && orgContext.isActive() && this.organizationLookup != null) {
			policy = this.organizationLookup.intersectOrganizationConnections(
					realm, orgContext.organization().id(), policy);
		}
		if (!policy.passwordAllowed()) {
			String resourceId = policy.registeredClientId() != null
					? policy.registeredClientId().toString()
					: (orgContext != null && orgContext.isActive()
							? orgContext.organization().publicId()
							: pendingClientId);
			this.auditLogService.record(
					realm.id(),
					null,
					null,
					AuditAction.LOGIN_FAILURE,
					"CLIENT",
					resourceId,
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					"reason=connection_disabled, method=password, clientId=" + pendingClientId
			);
			if (this.securityEventRecorder != null) {
				this.securityEventRecorder.recordEvent(
						realm.id(),
						SecurityEventType.LOGIN_FAILURE,
						pendingClientId,
						"password_disabled"
				);
			}
			response.sendRedirect(
					request.getContextPath() + "/realms/" + realm.name() + "/login?error=connection_disabled");
			return;
		}

		filterChain.doFilter(request, response);
	}

	private void ensureOrganizationBeansResolved(HttpServletRequest request) {
		if (this.orgBeansResolved) {
			return;
		}
		ServletContext servletContext = request.getServletContext();
		if (servletContext == null) {
			return;
		}
		WebApplicationContext appContext = WebApplicationContextUtils.findWebApplicationContext(servletContext);
		if (appContext != null) {
			if (this.organizationAuthContextService == null) {
				this.organizationAuthContextService = appContext
						.getBeanProvider(OrganizationAuthContextService.class)
						.getIfAvailable();
			}
			if (this.organizationLookup == null) {
				this.organizationLookup = appContext
						.getBeanProvider(OrganizationLookup.class)
						.getIfAvailable();
			}
			this.orgBeansResolved = true;
		}
	}

}
