package com.yigitucun.warden.security.web;

import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.util.Optional;

import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.application.ClientKeyResolver;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.mfa.application.EmailMfaSendResult;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.MfaChallengeOutcome;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.mfa.domain.MfaFactorType;
import com.yigitucun.warden.passkey.application.PasskeyAuthenticationResult;
import com.yigitucun.warden.passkey.application.PasskeyAuthenticationStart;
import com.yigitucun.warden.passkey.application.PasskeyException;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.passkey.domain.PendingPasskeyChallenge;
import com.yigitucun.warden.passkey.application.PasskeyWebDtos;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.application.LoginCompletionResult;
import com.yigitucun.warden.security.application.LoginCompletionService;
import com.yigitucun.warden.web.SafeRedirectValidator;
import com.yigitucun.warden.security.domain.MfaCompletionMethod;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@Controller
public class MfaLoginController {

	private final TotpMfaService totpMfaService;
	private final EmailMfaService emailMfaService;
	private final @Nullable PasskeyService passkeyService;
	private final @Nullable TrustedDeviceService trustedDeviceService;
	private final UserService userService;
	private final LoginCompletionService loginCompletionService;
	private final AuditLogService auditLogService;
	private final AttackProtectionPolicyService attackProtectionPolicyService;
	private final SecurityEventRecorder securityEventRecorder;
	private final OAuth2ClientService oauth2ClientService;
	private final @Nullable JsonMapper jsonMapper;
	private final Clock clock;

	@Autowired
	public MfaLoginController(
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			@Nullable PasskeyService passkeyService,
			@Nullable TrustedDeviceService trustedDeviceService,
			UserService userService,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			@Nullable JsonMapper jsonMapper
	) {
		this(
				totpMfaService,
				emailMfaService,
				passkeyService,
				trustedDeviceService,
				userService,
				loginCompletionService,
				auditLogService,
				attackProtectionPolicyService,
				securityEventRecorder,
				oauth2ClientService,
				jsonMapper,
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
		this(totpMfaService, null, null, null, userService, loginCompletionService, auditLogService, null, null, null, null, clock);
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
				null,
				null,
				userService,
				loginCompletionService,
				auditLogService,
				attackProtectionPolicyService,
				securityEventRecorder,
				oauth2ClientService,
				null,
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
		this(
				totpMfaService,
				emailMfaService,
				null,
				null,
				userService,
				loginCompletionService,
				auditLogService,
				attackProtectionPolicyService,
				securityEventRecorder,
				oauth2ClientService,
				null,
				clock
		);
	}

	MfaLoginController(
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			@Nullable PasskeyService passkeyService,
			@Nullable TrustedDeviceService trustedDeviceService,
			UserService userService,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			@Nullable JsonMapper jsonMapper,
			Clock clock
	) {
		this.totpMfaService = totpMfaService;
		this.emailMfaService = emailMfaService;
		this.passkeyService = passkeyService;
		this.trustedDeviceService = trustedDeviceService;
		this.userService = userService;
		this.loginCompletionService = loginCompletionService;
		this.auditLogService = auditLogService;
		this.attackProtectionPolicyService = attackProtectionPolicyService;
		this.securityEventRecorder = securityEventRecorder;
		this.oauth2ClientService = oauth2ClientService;
		this.jsonMapper = jsonMapper;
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
		boolean totpAvailable = realm.totpMfaEnabled() && this.totpMfaService.isMfaEnabled(realm.id(), user.id());
		boolean emailAvailable = isEmailFactorAvailable(realm, user, pending);
		boolean webauthnAvailable = this.passkeyService != null
				&& realm.isWebAuthnMfaUsable()
				&& this.passkeyService.hasPasskeys(realm.id(), user.id());
		if (!totpAvailable && !emailAvailable && !webauthnAvailable) {
			session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
			return "redirect:/realms/" + realm.name() + "/login?error=mfa_distinct_factor";
		}

		MfaFactorType activeFactor = resolveActiveFactor(factorParam, totpAvailable, emailAvailable, webauthnAvailable);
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
		model.addAttribute("csrfHeaderName", csrfToken.getHeaderName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("hasError", error != null);
		model.addAttribute("activeFactor", activeFactor.slug());
		model.addAttribute("totpAvailable", totpAvailable);
		model.addAttribute("emailAvailable", emailAvailable);
		model.addAttribute("webauthnAvailable", webauthnAvailable);
		model.addAttribute("recoveryCodesEnabled", realm.recoveryCodesEnabled());
		model.addAttribute("trustedDeviceEnabled", realm.trustedDeviceEnabled());
		model.addAttribute("trustedDeviceTtlDays", realm.trustedDeviceTtlDays());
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

		if (!pending.isEmailFactorAllowed()) {
			recordSameFactorMfaRejection(realm, user, request, "factor=email,reason=same_factor_as_primary");
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login/mfa?error");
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
			@RequestParam(name = "trustDevice", defaultValue = "false") boolean trustDevice,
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

		boolean totpAvailable = realm.totpMfaEnabled() && this.totpMfaService.isMfaEnabled(realm.id(), user.id());
		boolean emailAvailable = isEmailFactorAvailable(realm, user, pending);
		boolean webauthnAvailable = this.passkeyService != null
				&& realm.isWebAuthnMfaUsable()
				&& this.passkeyService.hasPasskeys(realm.id(), user.id());
		if (!totpAvailable && !emailAvailable && !webauthnAvailable) {
			session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login?error=mfa_distinct_factor");
			return;
		}

		MfaFactorType requestedFactor = MfaFactorType.parse(factorParam);
		if (requestedFactor == MfaFactorType.EMAIL && !pending.isEmailFactorAllowed()) {
			recordSameFactorMfaRejection(realm, user, request, "factor=email,reason=same_factor_as_primary");
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login/mfa?error");
			return;
		}

		MfaFactorType activeFactor = resolveActiveFactor(factorParam, totpAvailable, emailAvailable, webauthnAvailable);
		if (activeFactor == MfaFactorType.WEBAUTHN) {
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login/mfa?factor=webauthn");
			return;
		}
		String clientKey = ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService);

		if (activeFactor == MfaFactorType.EMAIL) {
			if (!pending.isEmailFactorAllowed()) {
				recordSameFactorMfaRejection(realm, user, request, "factor=email,reason=same_factor_as_primary");
				response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login/mfa?error");
				return;
			}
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

			completeAndRedirect(realm, user, pending.primaryAuthMethod(), MfaCompletionMethod.EMAIL,
					AuditAction.MFA_CHALLENGE_SUCCESS, "factor=email", "email_mfa",
					trustDevice, clientKey, session, request, response);
			return;
		}

		MfaChallengeOutcome outcome = this.totpMfaService.verifyChallenge(
				realm.id(), user.id(), code, realm.recoveryCodesEnabled());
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
		MfaCompletionMethod mfaMethod = outcome == MfaChallengeOutcome.RECOVERY_CODE_SUCCESS
				? MfaCompletionMethod.RECOVERY_CODE
				: MfaCompletionMethod.TOTP;
		completeAndRedirect(realm, user, pending.primaryAuthMethod(), mfaMethod,
				mfaAction, null, "mfa", trustDevice, clientKey, session, request, response);
	}

	@PostMapping(value = "/realms/{realm}/login/mfa/webauthn/options", produces = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<?> webauthnMfaOptions(HttpServletRequest request) {
		Realm realm = RealmContext.current();
		HttpSession session = request.getSession(false);
		PendingMfaAuthentication pending = getPendingForRealm(session, realm);
		if (pending == null || pending.isExpired(Instant.now(this.clock))) {
			if (session != null) {
				session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
				session.removeAttribute(PendingPasskeyChallenge.MFA_AUTHENTICATION_SESSION_ATTRIBUTE);
			}
			return mfaJsonError(HttpStatus.UNAUTHORIZED, "MFA session has expired");
		}
		if (this.passkeyService == null || !realm.isWebAuthnMfaUsable()) {
			return mfaJsonError(HttpStatus.FORBIDDEN, "WebAuthn 2FA is disabled for this realm");
		}
		Optional<User> userOpt = this.userService.findById(realm.id(), pending.userId());
		if (userOpt.isEmpty()) {
			session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
			return mfaJsonError(HttpStatus.UNAUTHORIZED, "User not found");
		}
		User user = userOpt.get();
		if (!isUserEligibleForMfa(realm, user, Instant.now(this.clock))) {
			session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
			return mfaJsonError(HttpStatus.FORBIDDEN, "User account is unavailable");
		}
		PasskeyAuthenticationStart start;
		try {
			start = this.passkeyService.beginSecondFactorAuthentication(
					realm, user, pending.isPasskeyPrimaryWithoutUv());
		}
		catch (PasskeyException ex) {
			return mfaJsonError(HttpStatus.BAD_REQUEST, ex.getMessage());
		}
		session.setAttribute(PendingPasskeyChallenge.MFA_AUTHENTICATION_SESSION_ATTRIBUTE, start.pendingChallenge());
		return ResponseEntity.ok()
				.contentType(MediaType.APPLICATION_JSON)
				.body(start.optionsJson());
	}

	@PostMapping(value = "/realms/{realm}/login/mfa/webauthn/verify", produces = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<?> webauthnMfaVerify(
			@RequestBody(required = false) String rawBody,
			HttpServletRequest request,
			HttpServletResponse response
	) {
		Realm realm = RealmContext.current();
		HttpSession session = request.getSession(false);
		PendingPasskeyChallenge pendingChallenge = consumeWebAuthnMfaChallenge(session);
		PendingMfaAuthentication pending = getPendingForRealm(session, realm);
		Instant now = Instant.now(this.clock);
		if (pending == null || pending.isExpired(now)) {
			if (session != null) {
				session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
			}
			return mfaJsonError(HttpStatus.UNAUTHORIZED, "MFA session has expired");
		}
		if (this.passkeyService == null || !realm.isWebAuthnMfaUsable()) {
			return mfaJsonError(HttpStatus.FORBIDDEN, "WebAuthn 2FA is disabled for this realm");
		}
		Optional<User> userOpt = this.userService.findById(realm.id(), pending.userId());
		if (userOpt.isEmpty() || !isUserEligibleForMfa(realm, userOpt.get(), now)) {
			session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
			return mfaJsonError(HttpStatus.UNAUTHORIZED, "User account is unavailable");
		}
		User user = userOpt.get();

		if (pendingChallenge == null
				|| !realm.id().equals(pendingChallenge.realmId())
				|| !pending.userId().equals(pendingChallenge.userId())) {
			recordWebAuthnMfaFailure(realm, user, request, "Invalid or missing WebAuthn 2FA challenge");
			return mfaJsonError(HttpStatus.UNAUTHORIZED, "WebAuthn verification failed");
		}
		if (pending.isPasskeyPrimaryWithoutUv() && !pendingChallenge.userVerificationRequired()) {
			recordWebAuthnMfaFailure(realm, user, request, "Non-UV WebAuthn challenge rejected after non-UV passkey login");
			return mfaJsonError(HttpStatus.FORBIDDEN,
					"User verification or a distinct second factor is required");
		}

		ExtractedWebAuthnMfaPayload payload = extractWebAuthnMfaPayload(rawBody);
		if (payload == null || payload.credentialJson() == null || payload.credentialJson().isBlank()) {
			recordWebAuthnMfaFailure(realm, user, request, "Missing WebAuthn 2FA assertion payload");
			return mfaJsonError(HttpStatus.BAD_REQUEST, "WebAuthn assertion payload is required");
		}

		PasskeyAuthenticationResult authResult;
		try {
			authResult = this.passkeyService.completeAuthentication(realm, pendingChallenge, payload.credentialJson());
		}
		catch (PasskeyException ex) {
			recordWebAuthnMfaFailure(realm, user, request, ex.getMessage());
			return mfaJsonError(HttpStatus.UNAUTHORIZED, "WebAuthn verification failed");
		}

		if (!pending.userId().equals(authResult.user().id())) {
			recordWebAuthnMfaFailure(realm, user, request, "WebAuthn credential user mismatch");
			return mfaJsonError(HttpStatus.UNAUTHORIZED, "WebAuthn verification failed");
		}
		if (pending.isPasskeyPrimaryWithoutUv() && !authResult.uvVerified()) {
			recordWebAuthnMfaFailure(realm, user, request, "Non-UV WebAuthn assertion rejected after non-UV passkey login");
			return mfaJsonError(HttpStatus.FORBIDDEN,
					"User verification or a distinct second factor is required");
		}

		String clientKey = ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService);
		PendingMfaAuthentication.PrimaryAuthMethod primaryAuthMethod = pending.primaryAuthMethod();
		MfaCompletionMethod mfaMethod = authResult.uvVerified()
				? MfaCompletionMethod.WEBAUTHN_UV
				: MfaCompletionMethod.WEBAUTHN;
		session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
		LoginCompletionResult completion = this.loginCompletionService.completeUserLogin(
				realm, user, true, false, primaryAuthMethod, null, mfaMethod, request, response);
		if (completion.isDenied()) {
			return ResponseEntity.status(HttpStatus.FORBIDDEN)
					.contentType(MediaType.APPLICATION_JSON)
					.body(new PasskeyWebDtos.PasskeyErrorResponse(
							HttpStatus.FORBIDDEN.value(),
							HttpStatus.FORBIDDEN.getReasonPhrase(),
							"Organization access denied",
							completion.targetUrl()
					));
		}

		if (payload.trustDevice() && realm.trustedDeviceEnabled() && this.trustedDeviceService != null) {
			this.trustedDeviceService.issueTrustedDevice(realm, user, request, response);
		}
		recordSuccessAudits(realm, user, AuditAction.MFA_CHALLENGE_SUCCESS, "factor=webauthn", "webauthn_mfa", clientKey, request);

		return ResponseEntity.ok(new PasskeyWebDtos.PasskeyLoginVerifyResponse(
				completion.status().name(),
				completion.targetUrl(),
				authResult.uvVerified()
		));
	}

	private void completeAndRedirect(
			Realm realm,
			User user,
			PendingMfaAuthentication.PrimaryAuthMethod primaryAuthMethod,
			MfaCompletionMethod mfaCompletionMethod,
			AuditAction mfaAction,
			String mfaAuditDetails,
			String securityEventDetail,
			boolean trustDevice,
			String clientKey,
			HttpSession session,
			HttpServletRequest request,
			HttpServletResponse response
	) throws IOException {
		session.removeAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE);
		session.removeAttribute(PendingPasskeyChallenge.MFA_AUTHENTICATION_SESSION_ATTRIBUTE);
		LoginCompletionResult result = this.loginCompletionService.completeUserLogin(
				realm, user, true, false, primaryAuthMethod, null, mfaCompletionMethod, request, response);

		if (!result.isDenied()) {
			if (trustDevice && realm.trustedDeviceEnabled() && this.trustedDeviceService != null) {
				this.trustedDeviceService.issueTrustedDevice(realm, user, request, response);
			}
			recordSuccessAudits(realm, user, mfaAction, mfaAuditDetails, securityEventDetail, clientKey, request);
		}

		String redirectTarget = SafeRedirectValidator.resolvePostLoginRedirect(
				result.targetUrl(),
				result.externalRedirect(),
				request.getContextPath() + "/"
		);
		response.sendRedirect(redirectTarget);
	}

	private void recordSuccessAudits(
			Realm realm,
			User user,
			AuditAction mfaAction,
			String mfaAuditDetails,
			String securityEventDetail,
			String clientKey,
			HttpServletRequest request
	) {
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
	}

	private void recordWebAuthnMfaFailure(Realm realm, User user, HttpServletRequest request, String reason) {
		String clientKey = ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService);
		if (this.attackProtectionPolicyService != null) {
			this.attackProtectionPolicyService.recordMfaFailure(
					realm.id(), user, request.getRemoteAddr(), request.getHeader("User-Agent"), clientKey);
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
					"factor=webauthn,reason=" + (reason != null && reason.length() > 80 ? reason.substring(0, 80) : reason)
			);
		}
	}

	private boolean isEmailFactorAvailable(Realm realm, User user, PendingMfaAuthentication pending) {
		return pending.isEmailFactorAllowed()
				&& this.emailMfaService != null
				&& this.emailMfaService.isEmailMfaUsable(realm, user);
	}

	private void recordSameFactorMfaRejection(Realm realm, User user, HttpServletRequest request, String details) {
		if (this.auditLogService != null) {
			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.MFA_CHALLENGE_FAILURE,
					"USER",
					user.id().toString(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					details
			);
		}
	}

	private boolean isUserEligibleForMfa(Realm realm, User user, Instant now) {
		boolean enabled = user.enabled() && (!realm.emailVerificationRequired() || user.emailVerified());
		boolean locked = this.attackProtectionPolicyService != null
				? this.attackProtectionPolicyService.isAccountLocked(realm.id(), user)
				: (realm.bruteForceEnabled() && user.isLocked(now));
		return enabled && !locked;
	}

	private PendingPasskeyChallenge consumeWebAuthnMfaChallenge(@Nullable HttpSession session) {
		if (session == null) {
			return null;
		}
		Object attr = session.getAttribute(PendingPasskeyChallenge.MFA_AUTHENTICATION_SESSION_ATTRIBUTE);
		session.removeAttribute(PendingPasskeyChallenge.MFA_AUTHENTICATION_SESSION_ATTRIBUTE);
		return attr instanceof PendingPasskeyChallenge challenge ? challenge : null;
	}

	private @Nullable ExtractedWebAuthnMfaPayload extractWebAuthnMfaPayload(@Nullable String rawBody) {
		if (rawBody == null || rawBody.isBlank() || this.jsonMapper == null) {
			return null;
		}
		try {
			JsonNode root = this.jsonMapper.readTree(rawBody);
			if (root == null || !root.isObject()) {
				return null;
			}
			boolean trustDevice = root.has("trustDevice") && root.get("trustDevice").asBoolean(false);
			if (root.has("credential")) {
				JsonNode credNode = root.get("credential");
				if (credNode == null || credNode.isNull()) {
					return null;
				}
				String credJson = credNode.isString()
						? credNode.asString()
						: this.jsonMapper.writeValueAsString(credNode);
				return new ExtractedWebAuthnMfaPayload(credJson, trustDevice);
			}
			return new ExtractedWebAuthnMfaPayload(rawBody, trustDevice);
		}
		catch (RuntimeException ex) {
			return null;
		}
	}

	private static ResponseEntity<PasskeyWebDtos.PasskeyErrorResponse> mfaJsonError(HttpStatus status, String message) {
		return ResponseEntity.status(status)
				.contentType(MediaType.APPLICATION_JSON)
				.body(new PasskeyWebDtos.PasskeyErrorResponse(status.value(), status.getReasonPhrase(), message));
	}

	private record ExtractedWebAuthnMfaPayload(String credentialJson, boolean trustDevice) {
	}

	private static MfaFactorType resolveActiveFactor(
			String factorParam,
			boolean totpAvailable,
			boolean emailAvailable,
			boolean webauthnAvailable
	) {
		MfaFactorType requested = MfaFactorType.parse(factorParam);
		if (requested == MfaFactorType.WEBAUTHN && webauthnAvailable) {
			return MfaFactorType.WEBAUTHN;
		}
		if (requested == MfaFactorType.EMAIL && emailAvailable) {
			return MfaFactorType.EMAIL;
		}
		if (requested == MfaFactorType.TOTP && totpAvailable) {
			return MfaFactorType.TOTP;
		}
		if (totpAvailable) {
			return MfaFactorType.TOTP;
		}
		if (webauthnAvailable) {
			return MfaFactorType.WEBAUTHN;
		}
		return MfaFactorType.EMAIL;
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
