package com.yigitucun.warden.security.application;

import java.time.Clock;
import java.time.Instant;
import java.util.Optional;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

@Component
public class LoginBruteForceListener {

	private final UserService userService;
	private final AuditLogService auditLogService;
	private final TotpMfaService totpMfaService;
	private final Clock clock;

	@Autowired
	public LoginBruteForceListener(
			UserService userService,
			AuditLogService auditLogService,
			TotpMfaService totpMfaService
	) {
		this(userService, auditLogService, totpMfaService, Clock.systemUTC());
	}

	LoginBruteForceListener(
			UserService userService,
			AuditLogService auditLogService,
			TotpMfaService totpMfaService,
			Clock clock
	) {
		this.userService = userService;
		this.auditLogService = auditLogService;
		this.totpMfaService = totpMfaService;
		this.clock = clock;
	}

	@EventListener
	public void onBadCredentials(AuthenticationFailureBadCredentialsEvent event) {
		Authentication authentication = event.getAuthentication();
		if (!(authentication instanceof UsernamePasswordAuthenticationToken)) {
			return;
		}
		Optional<Realm> realmOptional = RealmContext.currentOptional();
		if (realmOptional.isEmpty()) {
			return;
		}
		Realm realm = realmOptional.get();
		if (!realm.bruteForceEnabled()) {
			return;
		}
		String username = authentication.getName();
		if (username == null || username.isBlank()) {
			return;
		}
		Optional<User> userOptional = this.userService.findByUsername(realm.id(), username);
		if (userOptional.isEmpty()) {
			return;
		}
		User user = userOptional.get();
		User updated = this.userService.recordFailedLogin(
				realm.id(),
				user.id(),
				realm.maxLoginFailures(),
				realm.lockoutDurationSeconds()
		);
		if (updated.isLocked(Instant.now(this.clock))) {
			HttpServletRequest request = currentRequest();
			this.auditLogService.record(
					realm.id(),
					null,
					updated.username(),
					AuditAction.LOGIN_LOCKED,
					"USER",
					updated.id().toString(),
					request != null ? request.getRemoteAddr() : null,
					request != null ? request.getHeader("User-Agent") : null,
					"Account locked after " + updated.failedLoginAttempts() + " failed login attempts"
			);
		}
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
		if (userDetails.getMfaEnabled() != null && !userDetails.hasFailedLoginState()) {
			return;
		}
		this.userService.resetFailedLoginAttempts(userDetails.getRealmId(), userDetails.getUserId());
	}

	private static HttpServletRequest currentRequest() {
		if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes) {
			return attributes.getRequest();
		}
		return null;
	}

}
