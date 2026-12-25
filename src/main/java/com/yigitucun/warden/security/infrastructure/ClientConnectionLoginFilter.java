package com.yigitucun.warden.security.infrastructure;

import java.io.IOException;
import java.util.Optional;

import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.web.ClientKeyResolver;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.EffectiveClientConnections;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Enforces per-client password login rules on {@code POST /realms/{realm}/login}
 * after CSRF validation and before Turnstile or Argon2 credential verification.
 *
 * <p>Direct (non-OAuth2) logins have no pending OAuth2 {@code SavedRequest} client
 * and always pass through unaffected.
 */
public class ClientConnectionLoginFilter extends OncePerRequestFilter {

	private static final String REALMS_PREFIX = "/realms/";
	private static final String LOGIN_SUFFIX = "/login";

	private final ClientConnectionService clientConnectionService;
	private final AuditLogService auditLogService;
	private final SecurityEventRecorder securityEventRecorder;

	public ClientConnectionLoginFilter(
			ClientConnectionService clientConnectionService,
			AuditLogService auditLogService,
			SecurityEventRecorder securityEventRecorder
	) {
		this.clientConnectionService = clientConnectionService;
		this.auditLogService = auditLogService;
		this.securityEventRecorder = securityEventRecorder;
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
		Realm realm = realmOpt.get();
		String pendingClientId = ClientKeyResolver.resolvePendingOAuth2ClientId(request, realm.name());
		if (pendingClientId == null) {
			filterChain.doFilter(request, response);
			return;
		}

		EffectiveClientConnections policy =
				this.clientConnectionService.resolveEffectivePolicy(realm, pendingClientId);
		if (!policy.passwordAllowed()) {
			String resourceId = policy.registeredClientId() != null
					? policy.registeredClientId().toString()
					: pendingClientId;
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

}
