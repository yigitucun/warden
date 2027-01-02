package com.yigitucun.warden.account.web;

import java.util.List;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.InvalidMfaCodeException;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TotpSetupData;
import com.yigitucun.warden.mfa.domain.MfaFactorType;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import static com.yigitucun.warden.account.web.AccountWebSupport.HX_REQUEST_HEADER;
import static com.yigitucun.warden.account.web.AccountWebSupport.isHtmxRequest;

@Controller
@RequestMapping("/realms/{realm}/account")
public class AccountMfaController {

	private final AccountWebSupport support;
	private final CredentialService credentialService;
	private final TotpMfaService totpMfaService;
	private final EmailMfaService emailMfaService;
	private final AuditLogService auditLogService;
	private final WardenLocalizer localizer;

	public AccountMfaController(
			AccountWebSupport support,
			CredentialService credentialService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			AuditLogService auditLogService,
			WardenLocalizer localizer
	) {
		this.support = support;
		this.credentialService = credentialService;
		this.totpMfaService = totpMfaService;
		this.emailMfaService = emailMfaService;
		this.auditLogService = auditLogService;
		this.localizer = localizer;
	}

	@PostMapping("/mfa/setup")
	public String beginMfaSetup(
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = RealmContext.current();
		User user = this.support.requireUserInRealm(authentication, realm);

		if (!this.totpMfaService.isMfaEnabled(realm.id(), user.id())) {
			TotpSetupData setupData = this.totpMfaService.beginEnrollment(realm, user);
			model.addAttribute("mfaSetupData", setupData);
		}
		if (isHtmxRequest(hxRequest)) {
			this.support.populateCommon(model, realm, user, "security", csrfToken);
			this.support.populateMfaAttributes(model, realm, user);
			return "pages/account/mfaSection";
		}
		return "redirect:/realms/" + realm.name() + "/account/security";
	}

	@PostMapping("/mfa/cancel")
	public String cancelMfaSetup(
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = RealmContext.current();
		User user = this.support.requireUserInRealm(authentication, realm);

		this.totpMfaService.cancelPendingEnrollment(realm.id(), user.id());
		if (isHtmxRequest(hxRequest)) {
			this.support.populateCommon(model, realm, user, "security", csrfToken);
			this.support.populateMfaAttributes(model, realm, user);
			return "pages/account/mfaSection";
		}
		return "redirect:/realms/" + realm.name() + "/account/security";
	}

	@PostMapping("/mfa/confirm")
	public String confirmMfaSetup(
			@RequestParam(name = "code", defaultValue = "") String code,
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

		try {
			List<String> recoveryCodes = this.totpMfaService.confirmEnrollment(realm.id(), user.id(), code);
			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.MFA_ENABLED,
					"USER",
					user.id().toString(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					null
			);
			String statusMessage = this.localizer.text("account.mfa.status.enabled");
			if (isHtmxRequest(hxRequest)) {
				this.support.populateCommon(model, realm, user, "security", csrfToken);
				model.addAttribute("hasPassword", this.credentialService.hasPassword(realm.id(), user.id()));
				model.addAttribute("mfaEnabled", true);
				model.addAttribute("recoveryCodesEnabled", realm.recoveryCodesEnabled());
				model.addAttribute("mfaSetupRequired", false);
				model.addAttribute("canDisableTotp",
						!this.support.isMfaRequiredForCurrentUser(realm)
								|| this.emailMfaService.hasOtherEnrolledMfaFactorExcluding(realm, user, MfaFactorType.TOTP));
				model.addAttribute("mfaSetupData", null);
				model.addAttribute("unusedRecoveryCodes", (long) recoveryCodes.size());
				model.addAttribute("oneTimeRecoveryCodes", recoveryCodes);
				model.addAttribute("mfaErrorMessage", null);
				model.addAttribute("mfaStatusMessage", statusMessage);
				return "pages/account/mfaSection";
			}
			redirectAttributes.addFlashAttribute("oneTimeRecoveryCodes", recoveryCodes);
			redirectAttributes.addFlashAttribute("mfaStatusMessage", statusMessage);
			return "redirect:/realms/" + realm.name() + "/account/security";
		}
		catch (InvalidMfaCodeException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			return renderTotpError(realm, user, this.localizer.text("account.mfa.error.invalidCode"),
					hxRequest, csrfToken, model);
		}
	}

	@PostMapping("/mfa/recovery-codes/regenerate")
	public String regenerateRecoveryCodes(
			@RequestParam(name = "currentPassword", defaultValue = "") String currentPassword,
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

		if (!realm.recoveryCodesEnabled()) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			return renderTotpError(realm, user, this.localizer.text("account.mfa.error.recoveryCodesDisabled"),
					hxRequest, csrfToken, model);
		}
		if (!this.totpMfaService.isMfaEnabled(realm.id(), user.id())) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			return renderTotpError(realm, user, this.localizer.text("account.mfa.error.notEnabled"),
					hxRequest, csrfToken, model);
		}

		if (this.credentialService.hasPassword(realm.id(), user.id())) {
			String passwordError = verifyCurrentPasswordError(realm, user, currentPassword);
			if (passwordError != null) {
				response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
				return renderTotpError(realm, user, passwordError, hxRequest, csrfToken, model);
			}
		}

		List<String> newCodes = this.totpMfaService.regenerateRecoveryCodes(realm.id(), user.id());
		this.auditLogService.record(
				realm.id(),
				user.id(),
				user.username(),
				AuditAction.MFA_RECOVERY_CODES_REGENERATED,
				"USER",
				user.id().toString(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				null
		);

		String statusMessage = this.localizer.text("account.mfa.status.recoveryCodesRegenerated");
		if (isHtmxRequest(hxRequest)) {
			this.support.populateCommon(model, realm, user, "security", csrfToken);
			this.support.populateMfaAttributes(model, realm, user);
			model.addAttribute("oneTimeRecoveryCodes", newCodes);
			model.addAttribute("mfaStatusMessage", statusMessage);
			model.addAttribute("mfaErrorMessage", null);
			return "pages/account/mfaSection";
		}
		redirectAttributes.addFlashAttribute("oneTimeRecoveryCodes", newCodes);
		redirectAttributes.addFlashAttribute("mfaStatusMessage", statusMessage);
		return "redirect:/realms/" + realm.name() + "/account/security";
	}

	@PostMapping("/mfa/disable")
	public String disableMfa(
			@RequestParam(name = "currentPassword", defaultValue = "") String currentPassword,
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

		if (this.credentialService.hasPassword(realm.id(), user.id())) {
			String passwordError = verifyCurrentPasswordError(realm, user, currentPassword);
			if (passwordError != null) {
				response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
				return renderTotpError(realm, user, passwordError, hxRequest, csrfToken, model);
			}
		}

		if (this.support.isMfaRequiredForCurrentUser(realm)
				&& !this.emailMfaService.hasOtherEnrolledMfaFactorExcluding(realm, user, MfaFactorType.TOTP)) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			return renderTotpError(realm, user, this.localizer.text("account.mfa.error.lastFactorRequired"),
					hxRequest, csrfToken, model);
		}

		this.totpMfaService.disableMfa(realm.id(), user.id());
		this.auditLogService.record(
				realm.id(),
				user.id(),
				user.username(),
				AuditAction.MFA_DISABLED,
				"USER",
				user.id().toString(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				null
		);

		String statusMessage = this.localizer.text("account.mfa.status.disabled");
		if (isHtmxRequest(hxRequest)) {
			this.support.populateCommon(model, realm, user, "security", csrfToken);
			this.support.populateMfaAttributes(model, realm, user);
			model.addAttribute("mfaStatusMessage", statusMessage);
			return "pages/account/mfaSection";
		}
		redirectAttributes.addFlashAttribute("mfaStatusMessage", statusMessage);
		return "redirect:/realms/" + realm.name() + "/account/security";
	}

	@PostMapping("/mfa/email/enable")
	public String enableEmailMfa(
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

		try {
			User updated = this.emailMfaService.enableForUser(
					realm, user, request.getRemoteAddr(), request.getHeader("User-Agent"));
			String statusMessage = this.localizer.text("account.emailMfa.status.enabled");
			if (isHtmxRequest(hxRequest)) {
				this.support.populateCommon(model, realm, updated, "security", csrfToken);
				this.support.populateMfaAttributes(model, realm, updated);
				model.addAttribute("emailMfaStatusMessage", statusMessage);
				return "pages/account/emailMfaSection";
			}
			redirectAttributes.addFlashAttribute("emailMfaStatusMessage", statusMessage);
			return "redirect:/realms/" + realm.name() + "/account/security";
		}
		catch (IllegalStateException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = !realm.emailMfaEnabled()
					? this.localizer.text("account.emailMfa.error.realmDisabled")
					: this.localizer.text("account.emailMfa.error.verifiedEmailRequired");
			return renderEmailMfaError(realm, user, errorMessage, hxRequest, csrfToken, model);
		}
	}

	@PostMapping("/mfa/email/disable")
	public String disableEmailMfa(
			@RequestParam(name = "currentPassword", defaultValue = "") String currentPassword,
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

		if (this.credentialService.hasPassword(realm.id(), user.id())) {
			String passwordError = verifyCurrentPasswordError(realm, user, currentPassword);
			if (passwordError != null) {
				response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
				return renderEmailMfaError(realm, user, passwordError, hxRequest, csrfToken, model);
			}
		}

		try {
			User updated = this.emailMfaService.disableForUser(
					realm, user, request.getRemoteAddr(), request.getHeader("User-Agent"));
			String statusMessage = this.localizer.text("account.emailMfa.status.disabled");
			if (isHtmxRequest(hxRequest)) {
				this.support.populateCommon(model, realm, updated, "security", csrfToken);
				this.support.populateMfaAttributes(model, realm, updated);
				model.addAttribute("emailMfaStatusMessage", statusMessage);
				return "pages/account/emailMfaSection";
			}
			redirectAttributes.addFlashAttribute("emailMfaStatusMessage", statusMessage);
			return "redirect:/realms/" + realm.name() + "/account/security";
		}
		catch (IllegalStateException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			return renderEmailMfaError(realm, user, this.localizer.text("account.mfa.error.lastFactorRequired"),
					hxRequest, csrfToken, model);
		}
	}

	private String verifyCurrentPasswordError(Realm realm, User user, String currentPassword) {
		if (currentPassword.isEmpty()) {
			return this.localizer.text("account.security.error.currentPasswordRequired");
		}
		if (!this.credentialService.verifyPassword(realm.id(), user.id(), currentPassword)) {
			return this.localizer.text("account.security.error.currentPasswordInvalid");
		}
		return null;
	}

	private String renderTotpError(
			Realm realm,
			User user,
			String errorMessage,
			String hxRequest,
			CsrfToken csrfToken,
			Model model
	) {
		this.support.populateCommon(model, realm, user, "security", csrfToken);
		this.support.populateMfaAttributes(model, realm, user);
		model.addAttribute("mfaErrorMessage", errorMessage);
		model.addAttribute("mfaStatusMessage", null);
		if (isHtmxRequest(hxRequest)) {
			return "pages/account/mfaSection";
		}
		model.addAttribute("passwordErrorMessage", null);
		model.addAttribute("passwordStatusMessage", null);
		return "pages/account/security";
	}

	private String renderEmailMfaError(
			Realm realm,
			User user,
			String errorMessage,
			String hxRequest,
			CsrfToken csrfToken,
			Model model
	) {
		this.support.populateCommon(model, realm, user, "security", csrfToken);
		this.support.populateMfaAttributes(model, realm, user);
		model.addAttribute("emailMfaErrorMessage", errorMessage);
		model.addAttribute("emailMfaStatusMessage", null);
		if (isHtmxRequest(hxRequest)) {
			return "pages/account/emailMfaSection";
		}
		model.addAttribute("passwordErrorMessage", null);
		model.addAttribute("passwordStatusMessage", null);
		return "pages/account/security";
	}

}
