package com.yigitucun.warden.security.web;

import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.util.Optional;

import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.web.ClientKeyResolver;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.mfa.application.EmailMfaSendResult;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.MfaChallengeOutcome;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.domain.MfaFactorType;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.application.LoginCompletionResult;
import com.yigitucun.warden.security.application.LoginCompletionService;
import com.yigitucun.warden.security.application.SafeRedirectValidator;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class MfaLoginController {

	private final TotpMfaService totpMfaService;
	private final EmailMfaService emailMfaService;
	private final UserService userService;
	private final LoginCompletionService loginCompletionService;
	private final AuditLogService auditLogService;
	private final AttackProtectionPolicyService attackProtectionPolicyService;
	private final SecurityEventRecorder securityEventRecorder;
	private final OAuth2ClientService oauth2ClientService;
	private final Clock clock;

	@Autowired
	public MfaLoginController(
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			UserService userService,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService
	) {
		this(
				totpMfaService,
				emailMfaService,
				userService,
				loginCompletionService,
				auditLogService,
				attackProtectionPolicyService,
				securityEventRecorder,
				oauth2ClientService,
				Clock.systemUTC()
		);
	}

	MfaLoginController(
			TotpMfaService totpMfaService,
			UserService userService,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			Clock clock
	) {
		this(totpMfaService, null, userService, loginCompletionService, auditLogService, null, null, null, clock);
	}

	MfaLoginController(
			TotpMfaService totpMfaService,
			UserService userService,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			Clock clock
	) {
		this(
				totpMfaService,
				null,
				userService,
				loginCompletionService,
				auditLogService,
				attackProtectionPolicyService,
				securityEventRecorder,
				oauth2ClientService,
				clock
		);
	}

	MfaLoginController(
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			UserService userService,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			Clock clock
	) {
		this.totpMfaService = totpMfaService;
		this.emailMfaService = emailMfaService;
		this.userService = userService;
		this.loginCompletionService = loginCompletionService;
		this.auditLogService = auditLogService;
		this.attackProtectionPolicyService = attackProtectionPolicyService;
		this.securityEventRecorder = securityEventRecorder;
		this.oauth2ClientService = oauth2ClientService;
		this.clock = clock;
	}

	@GetMapping("/realms/{realm}/login/mfa")
	public String mfaForm(
			@RequestParam(name = "error", required = false) String error,
			@RequestParam(name = "factor", required = false) String factorParam,
			@RequestParam(name = "sent", required = false) String sentParam,
			@RequestParam(name = "cooldown", required = false) String cooldownParam,
			@RequestParam(name = "deliveryError", required = false) String deliveryErrorParam,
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

		Optional<User> userOpt = this.userService.findById(realm.id(), pending.userId());
		if (userOpt.isEmpty()) {
			session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
			return "redirect:/realms/" + realm.name() + "/login?error";
		}

		User user = userOpt.get();
		boolean totpAvailable = this.totpMfaService.isMfaEnabled(realm.id(), user.id());
		boolean emailAvailable = this.emailMfaService != null && this.emailMfaService.isEmailMfaUsable(realm, user);
		if (!totpAvailable && !emailAvailable) {
			session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
			return "redirect:/realms/" + realm.name() + "/login?error";
		}

		MfaFactorType activeFactor = resolveActiveFactor(factorParam, totpAvailable, emailAvailable);
		boolean emailSent = sentParam != null;
		boolean emailCooldown = cooldownParam != null;
		boolean emailDeliveryError = deliveryErrorParam != null;
		long resendCooldownSeconds = 0;

		if (activeFactor == MfaFactorType.EMAIL && this.emailMfaService != null) {
			boolean skipAutoSend = error != null || emailSent || emailCooldown || emailDeliveryError;
			if (!skipAutoSend && !this.emailMfaService.hasActiveUnexpiredChallenge(realm.id(), user.id())) {
				try {
					EmailMfaSendResult result = this.emailMfaService.sendChallenge(
							realm,
							user,
							request.getRemoteAddr(),
							request.getHeader("User-Agent")
					);
					if (result.status() == EmailMfaSendResult.Status.SENT) {
						emailSent = true;
						resendCooldownSeconds = result.cooldownRemainingSeconds();
					}
					else if (result.status() == EmailMfaSendResult.Status.COOLDOWN) {
						emailCooldown = true;
						resendCooldownSeconds = result.cooldownRemainingSeconds();
					}
					else {
						emailDeliveryError = true;
					}
				}
				catch (EmailDeliveryException | IllegalStateException ex) {
					emailDeliveryError = true;
				}
			}
			else {
				resendCooldownSeconds = this.emailMfaService.cooldownRemainingSeconds(realm.id(), user.id());
			}
		}

		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("username", pending.username());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("hasError", error != null);
		model.addAttribute("activeFactor", activeFactor.slug());
		model.addAttribute("totpAvailable", totpAvailable);
		model.addAttribute("emailAvailable", emailAvailable);
		model.addAttribute("maskedEmail", emailAvailable ? EmailMfaService.maskEmail(user.email()) : "");
		model.addAttribute("emailCodeLength", realm.emailMfaCodeLength());
		model.addAttribute("emailCodeLifetimeMinutes", realm.emailMfaCodeLifetimeMinutes());
		model.addAttribute("resendCooldownSeconds", resendCooldownSeconds);
		model.addAttribute("emailSent", emailSent);
		model.addAttribute("emailCooldown", emailCooldown);
		model.addAttribute("emailDeliveryError", emailDeliveryError);
		return "pages/login_mfa";
	}

	@PostMapping("/realms/{realm}/login/mfa/email/send")
	public void sendEmailMfaCode(
			HttpServletRequest request,
			HttpServletResponse response
	) throws IOException {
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
		boolean locked = this.attackProtectionPolicyService != null
				? this.attackProtectionPolicyService.isAccountLocked(realm.id(), user)
				: (realm.bruteForceEnabled() && user.isLocked(now));
		if (!enabled || locked) {
			session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login?error");
			return;
		}

		if (this.emailMfaService == null || !this.emailMfaService.isEmailMfaUsable(realm, user)) {
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login/mfa");
			return;
		}

		try {
			EmailMfaSendResult result = this.emailMfaService.sendChallenge(
					realm,
					user,
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			String statusFlag = switch (result.status()) {
				case SENT -> "sent";
				case COOLDOWN -> "cooldown";
				case UNAVAILABLE -> "deliveryError";
			};
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login/mfa?factor=email&" + statusFlag);
		}
		catch (EmailDeliveryException | IllegalStateException ex) {
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login/mfa?factor=email&deliveryError");
		}
	}

	@PostMapping("/realms/{realm}/login/mfa")
	public void verifyMfa(
			@RequestParam(name = "factor", required = false) String factorParam,
			@RequestParam(name = "code", defaultValue = "") String code,
			HttpServletRequest request,
			HttpServletResponse response
	) throws IOException {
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
		boolean locked = this.attackProtectionPolicyService != null
				? this.attackProtectionPolicyService.isAccountLocked(realm.id(), user)
				: (realm.bruteForceEnabled() && user.isLocked(now));
		if (!enabled || locked) {
			session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login?error");
			return;
		}

		boolean totpAvailable = this.totpMfaService.isMfaEnabled(realm.id(), user.id());
		boolean emailAvailable = this.emailMfaService != null && this.emailMfaService.isEmailMfaUsable(realm, user);
		if (!totpAvailable && !emailAvailable) {
			session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login?error");
			return;
		}

		MfaFactorType activeFactor = resolveActiveFactor(factorParam, totpAvailable, emailAvailable);
		String clientKey = ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService);

		if (activeFactor == MfaFactorType.EMAIL) {
			boolean verified = this.emailMfaService != null
					&& this.emailMfaService.verifyChallenge(
							realm,
							user,
							code,
							request.getRemoteAddr(),
							request.getHeader("User-Agent")
					);
			if (!verified) {
				if (this.attackProtectionPolicyService != null) {
					boolean lockedNow = this.attackProtectionPolicyService.recordMfaFailure(
							realm.id(),
							user,
							request.getRemoteAddr(),
							request.getHeader("User-Agent"),
							clientKey
					);
					if (lockedNow) {
						session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
						response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login?error");
						return;
					}
				}
				response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login/mfa?factor=email&error");
				return;
			}

			completeAndRedirect(realm, user, AuditAction.MFA_CHALLENGE_SUCCESS, "factor=email", "email_mfa", clientKey, session, request, response);
			return;
		}

		MfaChallengeOutcome outcome = this.totpMfaService.verifyChallenge(realm.id(), user.id(), code);
		if (outcome == MfaChallengeOutcome.FAILURE) {
			if (this.attackProtectionPolicyService != null) {
				boolean lockedNow = this.attackProtectionPolicyService.recordMfaFailure(
						realm.id(),
						user,
						request.getRemoteAddr(),
						request.getHeader("User-Agent"),
						clientKey
				);
				if (lockedNow) {
					session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
					response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login?error");
					return;
				}
			}
			else {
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
			}
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login/mfa?error");
			return;
		}

		AuditAction mfaAction = outcome == MfaChallengeOutcome.RECOVERY_CODE_SUCCESS
				? AuditAction.MFA_RECOVERY_CODE_USED
				: AuditAction.MFA_CHALLENGE_SUCCESS;
		completeAndRedirect(realm, user, mfaAction, null, "mfa", clientKey, session, request, response);
	}

	private void completeAndRedirect(
			Realm realm,
			User user,
			AuditAction mfaAction,
			String mfaAuditDetails,
			String securityEventDetail,
			String clientKey,
			HttpSession session,
			HttpServletRequest request,
			HttpServletResponse response
	) throws IOException {
		session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
		LoginCompletionResult result = this.loginCompletionService.completeUserLogin(
				realm, user, true, false, request, response);

		this.auditLogService.record(
				realm.id(),
				user.id(),
				user.username(),
				mfaAction,
				"USER",
				user.id().toString(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				mfaAuditDetails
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
		if (this.securityEventRecorder != null) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.LOGIN_SUCCESS, clientKey, securityEventDetail);
		}

		String redirectTarget = SafeRedirectValidator.resolvePostLoginRedirect(
				result.targetUrl(),
				result.externalRedirect(),
				request.getContextPath() + "/"
		);
		response.sendRedirect(redirectTarget);
	}

	private static MfaFactorType resolveActiveFactor(String factorParam, boolean totpAvailable, boolean emailAvailable) {
		MfaFactorType requested = MfaFactorType.parse(factorParam);
		if (requested == MfaFactorType.EMAIL && emailAvailable) {
			return MfaFactorType.EMAIL;
		}
		if (requested == MfaFactorType.TOTP && totpAvailable) {
			return MfaFactorType.TOTP;
		}
		return totpAvailable ? MfaFactorType.TOTP : MfaFactorType.EMAIL;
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
