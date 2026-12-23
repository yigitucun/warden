package com.yigitucun.warden.recovery.web;

import java.util.ArrayList;
import java.util.List;

import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.credential.application.PasswordPolicyViolationException;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.recovery.application.PasswordRecoveryService;
import com.yigitucun.warden.token.application.InvalidActionTokenException;
import com.yigitucun.warden.web.WardenLocalizer;
import com.yigitucun.warden.web.WardenPublicUrl;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

@Controller
public class PasswordRecoveryController {

	private final PasswordRecoveryService passwordRecoveryService;
	private final WardenLocalizer localizer;
	private final WardenPublicUrl publicUrl;

	public PasswordRecoveryController(
			PasswordRecoveryService passwordRecoveryService,
			WardenLocalizer localizer,
			WardenPublicUrl publicUrl
	) {
		this.passwordRecoveryService = passwordRecoveryService;
		this.localizer = localizer;
		this.publicUrl = publicUrl;
	}

	@GetMapping("/realms/{realm}/forgot-password")
	public String forgotPasswordForm(
			@RequestParam(name = "sent", required = false) String sent,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = requirePasswordResetEnabled();
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("sent", sent != null);
		return "pages/forgot_password";
	}

	@PostMapping("/realms/{realm}/forgot-password")
	public String requestPasswordReset(
			@RequestParam(name = "email", defaultValue = "") String email,
			HttpServletRequest request
	) {
		Realm realm = requirePasswordResetEnabled();
		String baseUrl = this.publicUrl.baseUrl();
		this.passwordRecoveryService.requestPasswordReset(
				realm,
				email,
				baseUrl,
				request.getRemoteAddr(),
				request.getHeader("User-Agent")
		);
		return "redirect:/realms/" + realm.name() + "/forgot-password?sent";
	}

	@GetMapping("/realms/{realm}/reset-password")
	public String resetPasswordForm(
			@RequestParam(name = "token", defaultValue = "") String token,
			CsrfToken csrfToken,
			HttpServletResponse response,
			Model model
	) {
		Realm realm = requirePasswordResetEnabled();
		try {
			this.passwordRecoveryService.verifyResetToken(realm, token);
			populateResetModel(model, realm, csrfToken, token.trim(), true, null);
		}
		catch (InvalidActionTokenException ex) {
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			populateResetModel(model, realm, csrfToken, "", false, null);
		}
		return "pages/reset_password";
	}

	@PostMapping("/realms/{realm}/reset-password")
	public String completePasswordReset(
			@RequestParam(name = "token", defaultValue = "") String token,
			@RequestParam(name = "password", defaultValue = "") String password,
			@RequestParam(name = "confirmPassword", defaultValue = "") String confirmPassword,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		Realm realm = requirePasswordResetEnabled();
		String trimmedToken = token.trim();

		try {
			this.passwordRecoveryService.verifyResetToken(realm, trimmedToken);
		}
		catch (InvalidActionTokenException ex) {
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			populateResetModel(model, realm, csrfToken, "", false, null);
			return "pages/reset_password";
		}

		String validationError = validatePasswordInput(realm, password, confirmPassword);
		if (validationError != null) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateResetModel(model, realm, csrfToken, trimmedToken, true, validationError);
			return "pages/reset_password";
		}

		try {
			this.passwordRecoveryService.completePasswordReset(
					realm,
					trimmedToken,
					password,
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			return "redirect:/realms/" + realm.name() + "/login?reset";
		}
		catch (PasswordPolicyViolationException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateResetModel(model, realm, csrfToken, trimmedToken, true, resolvePasswordPolicyError(ex));
			return "pages/reset_password";
		}
		catch (InvalidActionTokenException ex) {
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			populateResetModel(model, realm, csrfToken, "", false, null);
			return "pages/reset_password";
		}
	}

	private static Realm requirePasswordResetEnabled() {
		Realm realm = RealmContext.current();
		if (!realm.passwordResetEnabled()) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Password reset is disabled");
		}
		return realm;
	}

	private static void populateResetModel(
			Model model,
			Realm realm,
			CsrfToken csrfToken,
			String token,
			boolean tokenValid,
			String errorMessage
	) {
		model.addAttribute("realm", realm);
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("token", token);
		model.addAttribute("tokenValid", tokenValid);
		model.addAttribute("errorMessage", errorMessage);
	}

	private String validatePasswordInput(Realm realm, String password, String confirmPassword) {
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
