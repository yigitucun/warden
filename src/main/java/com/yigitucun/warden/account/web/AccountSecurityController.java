package com.yigitucun.warden.account.web;

import java.util.ArrayList;
import java.util.List;

import com.yigitucun.warden.attackprotection.application.BreachedPasswordService;
import com.yigitucun.warden.attackprotection.application.BreachedPasswordService.BreachedPasswordEvaluation;
import com.yigitucun.warden.attackprotection.domain.HibpFlow;
import com.yigitucun.warden.attackprotection.application.ClientKeyResolver;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.credential.application.PasswordPolicyViolationException;
import com.yigitucun.warden.credential.application.PasswordReuseException;
import com.yigitucun.warden.email.application.EmailRecipient;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import static com.yigitucun.warden.account.web.AccountWebSupport.HX_REQUEST_HEADER;
import static com.yigitucun.warden.account.web.AccountWebSupport.isHtmxRequest;

@Controller
@RequestMapping("/realms/{realm}/account")
public class AccountSecurityController {

	private final AccountWebSupport support;
	private final CredentialService credentialService;
	private final UserSessionService userSessionService;
	private final TrustedDeviceService trustedDeviceService;
	private final OAuth2ClientService oauth2ClientService;
	private final BreachedPasswordService breachedPasswordService;
	private final AuditLogService auditLogService;
	private final WardenLocalizer localizer;

	public AccountSecurityController(
			AccountWebSupport support,
			CredentialService credentialService,
			UserSessionService userSessionService,
			TrustedDeviceService trustedDeviceService,
			OAuth2ClientService oauth2ClientService,
			BreachedPasswordService breachedPasswordService,
			AuditLogService auditLogService,
			WardenLocalizer localizer
	) {
		this.support = support;
		this.credentialService = credentialService;
		this.userSessionService = userSessionService;
		this.trustedDeviceService = trustedDeviceService;
		this.oauth2ClientService = oauth2ClientService;
		this.breachedPasswordService = breachedPasswordService;
		this.auditLogService = auditLogService;
		this.localizer = localizer;
	}

	@GetMapping("/security")
	public String security(Authentication authentication, CsrfToken csrfToken, Model model) {
		Realm realm = RealmContext.current();
		User user = this.support.requireUserInRealm(authentication, realm);

		this.support.populateCommon(model, realm, user, "security", csrfToken);
		this.support.populateMfaAttributes(model, realm, user);
		if (!model.containsAttribute("passwordErrorMessage")) {
			model.addAttribute("passwordErrorMessage", null);
		}
		if (!model.containsAttribute("passwordStatusMessage")) {
			model.addAttribute("passwordStatusMessage", null);
		}
		if (!model.containsAttribute("passwordWarningMessage")) {
			model.addAttribute("passwordWarningMessage", null);
		}
		return "pages/account/security";
	}

	@PostMapping("/password")
	public String changePassword(
			@RequestParam(name = "currentPassword", defaultValue = "") String currentPassword,
			@RequestParam(name = "newPassword", defaultValue = "") String newPassword,
			@RequestParam(name = "confirmPassword", defaultValue = "") String confirmPassword,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = RealmContext.current();
		User user = this.support.requireUserInRealm(authentication, realm);

		boolean hasPassword = this.credentialService.hasPassword(realm.id(), user.id());
		if (hasPassword) {
			if (currentPassword.isEmpty()) {
				response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
				return renderPasswordError(realm, user, true,
						this.localizer.text("account.security.error.currentPasswordRequired"), hxRequest, csrfToken, model);
			}
			if (!this.credentialService.verifyPassword(realm.id(), user.id(), currentPassword)) {
				response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
				return renderPasswordError(realm, user, true,
						this.localizer.text("account.security.error.currentPasswordInvalid"), hxRequest, csrfToken, model);
			}
		}
		String validationError = validateNewPassword(realm, newPassword, confirmPassword);
		if (validationError != null) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			return renderPasswordError(realm, user, hasPassword, validationError, hxRequest, csrfToken, model);
		}

		try {
			this.credentialService.validatePassword(realm.id(), newPassword);
			if (hasPassword) {
				this.credentialService.assertPasswordNotReused(realm.id(), user.id(), newPassword);
			}
			BreachedPasswordEvaluation hibpResult = this.breachedPasswordService.evaluate(
					realm.id(),
					newPassword,
					HibpFlow.PASSWORD_CHANGE,
					ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService),
					EmailRecipient.fromUser(user)
			);
			if (hibpResult == BreachedPasswordEvaluation.BLOCKED) {
				response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
				return renderPasswordError(realm, user, hasPassword,
						this.localizer.text("attackProtection.hibp.blocked"), hxRequest, csrfToken, model);
			}
			if (hibpResult == BreachedPasswordEvaluation.UNAVAILABLE_FAIL_CLOSED) {
				response.setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
				return renderPasswordError(realm, user, hasPassword,
						this.localizer.text("attackProtection.hibp.unavailable"), hxRequest, csrfToken, model);
			}

			this.credentialService.setPassword(realm.id(), user.id(), newPassword);
			HttpSession session = request.getSession(false);
			this.userSessionService.revokeOtherUserSessions(
					realm.id(), user.id(), session != null ? session.getId() : null);
			if (this.trustedDeviceService != null) {
				this.trustedDeviceService.revokeAllDevices(realm.id(), user.id());
				this.trustedDeviceService.clearCookie(realm, request, response);
			}

			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.USER_PASSWORD_CHANGED,
					"USER",
					user.id().toString(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					null
			);

			String statusMessage = this.localizer.text(
					hasPassword ? "account.security.status.passwordChanged" : "account.security.status.passwordSet");
			String warningMessage = hibpResult == BreachedPasswordEvaluation.WARN
					? this.localizer.text("attackProtection.hibp.warning")
					: null;
			if (isHtmxRequest(hxRequest)) {
				this.support.populateCommon(model, realm, user, "security", csrfToken);
				model.addAttribute("hasPassword", true);
				model.addAttribute("passwordErrorMessage", null);
				model.addAttribute("passwordStatusMessage", statusMessage);
				model.addAttribute("passwordWarningMessage", warningMessage);
				return "pages/account/passwordForm";
			}
			redirectAttributes.addFlashAttribute("passwordStatusMessage", statusMessage);
			if (warningMessage != null) {
				redirectAttributes.addFlashAttribute("passwordWarningMessage", warningMessage);
			}
			return "redirect:/realms/" + realm.name() + "/account/security";
		}
		catch (PasswordReuseException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			return renderPasswordError(realm, user, hasPassword,
					this.localizer.text("account.security.error.passwordReused", ex.getHistoryCount()), hxRequest, csrfToken, model);
		}
		catch (PasswordPolicyViolationException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			return renderPasswordError(realm, user, hasPassword, resolvePasswordPolicyError(ex), hxRequest, csrfToken, model);
		}
	}

	private String renderPasswordError(
			Realm realm,
			User user,
			boolean hasPassword,
			String errorMessage,
			String hxRequest,
			CsrfToken csrfToken,
			Model model
	) {
		this.support.populateCommon(model, realm, user, "security", csrfToken);
		model.addAttribute("hasPassword", hasPassword);
		model.addAttribute("passwordErrorMessage", errorMessage);
		model.addAttribute("passwordStatusMessage", null);
		model.addAttribute("passwordWarningMessage", null);
		if (isHtmxRequest(hxRequest)) {
			return "pages/account/passwordForm";
		}
		this.support.populateMfaAttributes(model, realm, user);
		return "pages/account/security";
	}

	private String validateNewPassword(Realm realm, String password, String confirmPassword) {
		if (password == null || password.isBlank()) {
			return this.localizer.text("admin.users.error.passwordRequired");
		}
		if (password.length() > CredentialService.MAX_PASSWORD_LENGTH) {
			return this.localizer.text(
					"admin.users.error.passwordLength",
					realm.passwordMinLength(),
					CredentialService.MAX_PASSWORD_LENGTH
			);
		}
		if (!password.equals(confirmPassword)) {
			return this.localizer.text("admin.users.error.passwordMismatch");
		}
		return null;
	}

	private String resolvePasswordPolicyError(PasswordPolicyViolationException ex) {
		if (ex.getViolations().size() == 1
				&& ex.getViolations().contains(PasswordPolicyViolationException.Violation.TOO_SHORT)) {
			return this.localizer.text(
					"admin.users.error.passwordLength",
					ex.getMinLength(),
					CredentialService.MAX_PASSWORD_LENGTH
			);
		}
		List<String> parts = new ArrayList<>();
		for (PasswordPolicyViolationException.Violation violation : ex.getViolations()) {
			switch (violation) {
				case TOO_SHORT -> parts.add(this.localizer.text("admin.users.error.passwordPolicy.tooShort", ex.getMinLength()));
				case MISSING_UPPERCASE -> parts.add(this.localizer.text("admin.users.error.passwordPolicy.uppercase"));
				case MISSING_LOWERCASE -> parts.add(this.localizer.text("admin.users.error.passwordPolicy.lowercase"));
				case MISSING_DIGIT -> parts.add(this.localizer.text("admin.users.error.passwordPolicy.digit"));
				case MISSING_SPECIAL -> parts.add(this.localizer.text("admin.users.error.passwordPolicy.special"));
			}
		}
		return this.localizer.text("admin.users.error.passwordPolicy.prefix", String.join(", ", parts));
	}

}
