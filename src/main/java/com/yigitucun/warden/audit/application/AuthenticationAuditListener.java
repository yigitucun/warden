package com.yigitucun.warden.audit.application;

import java.util.UUID;

import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

@Component
public class AuthenticationAuditListener {

	private final AuditLogService auditLogService;
	private final TotpMfaService totpMfaService;

	public AuthenticationAuditListener(AuditLogService auditLogService, TotpMfaService totpMfaService) {
		this.auditLogService = auditLogService;
		this.totpMfaService = totpMfaService;
	}

	@EventListener
	public void onAuthenticationSuccess(AuthenticationSuccessEvent event) {
		Authentication authentication = event.getAuthentication();
		if (authentication == null || !(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			return;
		}
		if (this.totpMfaService.isMfaEnabled(userDetails.getRealmId(), userDetails.getUserId())) {
			return;
		}
		HttpServletRequest request = currentRequest();
		this.auditLogService.record(
				userDetails.getRealmId(),
				userDetails.getUserId(),
				userDetails.getUsername(),
				AuditAction.LOGIN_SUCCESS,
				"USER",
				userDetails.getUserId().toString(),
				request != null ? request.getRemoteAddr() : null,
				request != null ? request.getHeader("User-Agent") : null,
				null
		);
	}

	@EventListener
	public void onAuthenticationFailure(AbstractAuthenticationFailureEvent event) {
		Authentication authentication = event.getAuthentication();
		if (!(authentication instanceof UsernamePasswordAuthenticationToken)) {
			return;
		}
		UUID realmId = RealmContext.currentOptional().map(Realm::id).orElse(null);
		String username = authentication.getName();
		HttpServletRequest request = currentRequest();
		String reason = event.getException() != null ? event.getException().getClass().getSimpleName() : null;
		this.auditLogService.record(
				realmId,
				null,
				username,
				AuditAction.LOGIN_FAILURE,
				"USER",
				username,
				request != null ? request.getRemoteAddr() : null,
				request != null ? request.getHeader("User-Agent") : null,
				reason
		);
	}

	private static HttpServletRequest currentRequest() {
		if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes) {
			return attributes.getRequest();
		}
		return null;
	}

}
