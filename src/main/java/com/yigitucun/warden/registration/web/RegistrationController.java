package com.yigitucun.warden.registration.web;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.credential.application.PasswordPolicyViolationException;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.registration.application.RegistrationService;
import com.yigitucun.warden.token.application.InvalidActionTokenException;
import com.yigitucun.warden.user.application.UserAlreadyExistsException;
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
public class RegistrationController {

	private final RegistrationService registrationService;
	private final IdentityProviderService identityProviderService;
	private final WardenLocalizer localizer;
	private final WardenPublicUrl publicUrl;

	public RegistrationController(
			RegistrationService registrationService,
			IdentityProviderService identityProviderService,
			WardenLocalizer localizer,
			WardenPublicUrl publicUrl
	) {
		this.registrationService = registrationService;
		this.identityProviderService = identityProviderService;
		this.localizer = localizer;
		this.publicUrl = publicUrl;
	}

	@GetMapping("/realms/{realm}/register")
	public String registerForm(CsrfToken csrfToken, Model model) {
		Realm realm = requireRegistrationEnabled();
		populateRegisterModel(model, realm, csrfToken, "", "", "", "", null);
		return "pages/register";
	}

	@PostMapping("/realms/{realm}/register")
	public String register(
			@RequestParam(name = "username", defaultValue = "") String username,
			@RequestParam(name = "email", defaultValue = "") String email,
			@RequestParam(name = "firstName", defaultValue = "") String firstName,
			@RequestParam(name = "lastName", defaultValue = "") String lastName,
			@RequestParam(name = "password", defaultValue = "") String password,
			@RequestParam(name = "confirmPassword", defaultValue = "") String confirmPassword,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		Realm realm = requireRegistrationEnabled();
		String trimmedUsername = username.trim();
		String trimmedEmail = email.trim();
		String trimmedFirstName = firstName.trim();
		String trimmedLastName = lastName.trim();

		String preValidationError = validatePasswordInput(realm, password, confirmPassword);
		if (preValidationError != null) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateRegisterModel(model, realm, csrfToken,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName, preValidationError);
			return "pages/register";
		}

		try {
			String baseUrl = this.publicUrl.baseUrl();
			this.registrationService.register(
					realm,
					trimmedUsername,
					trimmedEmail,
					trimmedFirstName,
					trimmedLastName,
					password,
					baseUrl,
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			String query = realm.emailVerificationRequired() ? "?registered=verify" : "?registered";
			return "redirect:/realms/" + realm.name() + "/login" + query;
		}
		catch (UserAlreadyExistsException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.localizer.text("register.error.alreadyExists");
			populateRegisterModel(model, realm, csrfToken,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName, errorMessage);
			return "pages/register";
		}
		catch (PasswordPolicyViolationException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolvePasswordPolicyError(ex);
			populateRegisterModel(model, realm, csrfToken,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName, errorMessage);
			return "pages/register";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveValidationError(trimmedUsername, trimmedEmail, ex);
			populateRegisterModel(model, realm, csrfToken,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName, errorMessage);
			return "pages/register";
		}
	}

	@GetMapping("/realms/{realm}/verify-email")
	public String verifyEmail(
			@RequestParam(name = "token", defaultValue = "") String token,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		Realm realm = RealmContext.current();
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		try {
			this.registrationService.verifyEmail(
					realm,
					token,
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			model.addAttribute("verified", true);
		}
		catch (InvalidActionTokenException ex) {
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			model.addAttribute("verified", false);
		}
		return "pages/verify_email";
	}

	private static Realm requireRegistrationEnabled() {
		Realm realm = RealmContext.current();
		if (!realm.registrationEnabled()) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Registration is disabled");
		}
		return realm;
	}

	private void populateRegisterModel(
			Model model,
			Realm realm,
			CsrfToken csrfToken,
			String username,
			String email,
			String firstName,
			String lastName,
			String errorMessage
	) {
		model.addAttribute("realm", realm);
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("username", username);
		model.addAttribute("email", email);
		model.addAttribute("firstName", firstName);
		model.addAttribute("lastName", lastName);
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("identityProviders", this.identityProviderService.findEnabledByRealm(realm.id()));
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

	private String resolveValidationError(String trimmedUsername, String trimmedEmail, IllegalArgumentException ex) {
		if (trimmedUsername.isEmpty()) {
			return this.localizer.text("admin.users.error.usernameRequired");
		}
		if (trimmedEmail.isEmpty()) {
			return this.localizer.text("register.error.emailRequired");
		}
		String message = ex.getMessage();
		if (message != null && message.toLowerCase(Locale.ROOT).contains("email")) {
			return this.localizer.text("admin.users.error.emailInvalid");
		}
		return this.localizer.text("admin.users.error.usernameInvalid");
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
