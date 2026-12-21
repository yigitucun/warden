package com.yigitucun.warden.security.web;

import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.mfa.application.MfaChallengeOutcome;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.context.DelegatingSecurityContextRepository;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class MfaLoginController {

	private final TotpMfaService totpMfaService;
	private final UserService userService;
	private final GroupService groupService;
	private final UserSessionService userSessionService;
	private final AuditLogService auditLogService;
	private final Clock clock;
	private final SecurityContextRepository securityContextRepository = new DelegatingSecurityContextRepository(
			new RequestAttributeSecurityContextRepository(),
			new HttpSessionSecurityContextRepository()
	);
	private final SavedRequestAwareAuthenticationSuccessHandler successHandler = new SavedRequestAwareAuthenticationSuccessHandler();

	@Autowired
	public MfaLoginController(
			TotpMfaService totpMfaService,
			UserService userService,
			GroupService groupService,
			UserSessionService userSessionService,
			AuditLogService auditLogService
	) {
		this(totpMfaService, userService, groupService, userSessionService, auditLogService, Clock.systemUTC());
	}

	MfaLoginController(
			TotpMfaService totpMfaService,
			UserService userService,
			GroupService groupService,
			UserSessionService userSessionService,
			AuditLogService auditLogService,
			Clock clock
	) {
		this.totpMfaService = totpMfaService;
		this.userService = userService;
		this.groupService = groupService;
		this.userSessionService = userSessionService;
		this.auditLogService = auditLogService;
		this.clock = clock;
	}

	@GetMapping("/realms/{realm}/login/mfa")
	public String mfaForm(
			@RequestParam(name = "error", required = false) String error,
			CsrfToken csrfToken,
			HttpServletRequest request,
			Model model
	) {
		Realm realm = RealmContext.current();
		HttpSession session = request.getSession(false);
		PendingMfaAuthentication pending = getPendingForRealm(session, realm);
		if (pending == null) {
			return "redirect:/realms/" + realm.name() + "/login";
		}
		if (pending.isExpired(Instant.now(this.clock))) {
			session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
			return "redirect:/realms/" + realm.name() + "/login?error";
		}

		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("username", pending.username());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("hasError", error != null);
		return "pages/login_mfa";
	}

	@PostMapping("/realms/{realm}/login/mfa")
	public void verifyMfa(
			@RequestParam(name = "code", defaultValue = "") String code,
			HttpServletRequest request,
			HttpServletResponse response
	) throws IOException, ServletException {
		Realm realm = RealmContext.current();
		HttpSession session = request.getSession(false);
		PendingMfaAuthentication pending = getPendingForRealm(session, realm);
		if (pending == null) {
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login");
			return;
		}

		Instant now = Instant.now(this.clock);
		if (pending.isExpired(now)) {
			session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login?error");
			return;
		}

		Optional<User> userOpt = this.userService.findById(realm.id(), pending.userId());
		if (userOpt.isEmpty()) {
			session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login?error");
			return;
		}

		User user = userOpt.get();
		boolean enabled = user.enabled() && (!realm.emailVerificationRequired() || user.emailVerified());
		boolean locked = realm.bruteForceEnabled() && user.isLocked(now);
		if (!enabled || locked) {
			session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login?error");
			return;
		}

		MfaChallengeOutcome outcome = this.totpMfaService.verifyChallenge(realm.id(), user.id(), code);
		if (outcome == MfaChallengeOutcome.FAILURE) {
			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.MFA_CHALLENGE_FAILURE,
					"USER",
					user.id().toString(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					null
			);
			if (realm.bruteForceEnabled()) {
				User updated = this.userService.recordFailedLogin(
						realm.id(),
						user.id(),
						realm.maxLoginFailures(),
						realm.lockoutDurationSeconds()
				);
				if (updated.isLocked(now)) {
					this.auditLogService.record(
							realm.id(),
							null,
							updated.username(),
							AuditAction.LOGIN_LOCKED,
							"USER",
							updated.id().toString(),
							request.getRemoteAddr(),
							request.getHeader("User-Agent"),
							"Account locked after " + updated.failedLoginAttempts() + " failed login attempts"
					);
					session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
					response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login?error");
					return;
				}
			}
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login/mfa?error");
			return;
		}

		session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
		String newSessionId = request.changeSessionId();
		this.userService.resetFailedLoginAttempts(realm.id(), user.id());

		List<String> roles = this.groupService.findEffectiveRoleNamesByUser(realm.id(), user.id());
		WardenUserDetails userDetails = new WardenUserDetails(
				realm.id(),
				user.id(),
				user.username(),
				null,
				true,
				true,
				roles
		);
		UsernamePasswordAuthenticationToken authToken = UsernamePasswordAuthenticationToken.authenticated(
				userDetails,
				null,
				userDetails.getAuthorities()
		);

		SecurityContext context = SecurityContextHolder.createEmptyContext();
		context.setAuthentication(authToken);
		SecurityContextHolder.setContext(context);
		this.securityContextRepository.saveContext(context, request, response);

		this.userSessionService.recordSession(
				realm.id(),
				user.id(),
				newSessionId,
				request.getRemoteAddr(),
				request.getHeader("User-Agent")
		);

		AuditAction mfaAction = outcome == MfaChallengeOutcome.RECOVERY_CODE_SUCCESS
				? AuditAction.MFA_RECOVERY_CODE_USED
				: AuditAction.MFA_CHALLENGE_SUCCESS;
		this.auditLogService.record(
				realm.id(),
				user.id(),
				user.username(),
				mfaAction,
				"USER",
				user.id().toString(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				null
		);
		this.auditLogService.record(
				realm.id(),
				user.id(),
				user.username(),
				AuditAction.LOGIN_SUCCESS,
				"USER",
				user.id().toString(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				null
		);

		this.successHandler.onAuthenticationSuccess(request, response, authToken);
	}

	private static PendingMfaAuthentication getPendingForRealm(HttpSession session, Realm realm) {
		if (session == null || realm == null) {
			return null;
		}
		Object attr = session.getAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
		if (!(attr instanceof PendingMfaAuthentication pending)) {
			return null;
		}
		return realm.id().equals(pending.realmId()) ? pending : null;
	}

}
