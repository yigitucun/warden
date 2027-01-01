package com.yigitucun.warden.security.application;

import java.util.UUID;

import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.application.ClientKeyResolver;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.EmailNotVerifiedException;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.AccountExpiredException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.CredentialsExpiredException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

@Component
public class AuthenticationAuditListener {

	private final AuditLogService auditLogService;
	private final TotpMfaService totpMfaService;
	private final SecurityEventRecorder securityEventRecorder;
	private final OAuth2ClientService oauth2ClientService;

	public AuthenticationAuditListener(
			AuditLogService auditLogService,
			TotpMfaService totpMfaService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService
	) {
		this.auditLogService = auditLogService;
		this.totpMfaService = totpMfaService;
		this.securityEventRecorder = securityEventRecorder;
		this.oauth2ClientService = oauth2ClientService;
	}

	@EventListener
	public void onAuthenticationSuccess(AuthenticationSuccessEvent event) {
		Authentication authentication = event.getAuthentication();
		if (authentication == null || !(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			return;
		}
		boolean mfaEnabled = userDetails.getMfaEnabled() != null
				? userDetails.getMfaEnabled()
				: this.totpMfaService.isMfaEnabled(userDetails.getRealmId(), userDetails.getUserId());
		if (mfaEnabled) {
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
		this.securityEventRecorder.recordEvent(
				userDetails.getRealmId(),
				SecurityEventType.LOGIN_SUCCESS,
				ClientKeyResolver.resolveFromRequest(request, userDetails.getRealmId(), this.oauth2ClientService),
				"password"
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
		String reason = resolveFailureReason(event.getException());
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
		if (realmId != null) {
			this.securityEventRecorder.recordEvent(
					realmId,
					SecurityEventType.LOGIN_FAILURE,
					ClientKeyResolver.resolveFromRequest(request, realmId, this.oauth2ClientService),
					"password"
			);
		}
	}

	private static String resolveFailureReason(AuthenticationException exception) {
		if (exception == null) {
			return null;
		}
		if (exception instanceof EmailNotVerifiedException) {
			return "Email not verified";
		}
		if (exception instanceof DisabledException) {
			return "Account disabled";
		}
		if (exception instanceof LockedException) {
			return "Account locked";
		}
		if (exception instanceof BadCredentialsException || exception instanceof UsernameNotFoundException) {
			return "Invalid credentials";
		}
		if (exception instanceof AccountExpiredException) {
			return "Account expired";
		}
		if (exception instanceof CredentialsExpiredException) {
			return "Credentials expired";
		}
		return exception.getClass().getSimpleName();
	}

	private static HttpServletRequest currentRequest() {
		if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes) {
			return attributes.getRequest();
		}
		return null;
	}

}
