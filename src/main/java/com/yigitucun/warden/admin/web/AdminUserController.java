package com.yigitucun.warden.admin.web;

import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.credential.application.PasswordPolicyViolationException;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.registration.application.RegistrationService;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.user.application.UserAlreadyExistsException;
import com.yigitucun.warden.user.application.UserNotFoundException;
import com.yigitucun.warden.user.application.UserPage;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenLocalizer;
import com.yigitucun.warden.web.WardenPublicUrl;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
@RequestMapping("/admin/realms/{realm}/users")
public class AdminUserController {

	private final UserService userService;
	private final CredentialService credentialService;
	private final RealmSmtpService realmSmtpService;
	private final RegistrationService registrationService;
	private final UserSessionService userSessionService;
	private final AuditLogService auditLogService;
	private final AdminUserViewSupport support;
	private final WardenLocalizer localizer;
	private final WardenPublicUrl publicUrl;

	public AdminUserController(
			UserService userService,
			CredentialService credentialService,
			RealmSmtpService realmSmtpService,
			RegistrationService registrationService,
			UserSessionService userSessionService,
			AuditLogService auditLogService,
			AdminUserViewSupport support,
			WardenLocalizer localizer,
			WardenPublicUrl publicUrl
	) {
		this.userService = userService;
		this.credentialService = credentialService;
		this.realmSmtpService = realmSmtpService;
		this.registrationService = registrationService;
		this.userSessionService = userSessionService;
		this.auditLogService = auditLogService;
		this.support = support;
		this.localizer = localizer;
		this.publicUrl = publicUrl;
	}

	@GetMapping
	public String list(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
		String trimmedQuery = query.trim();
		UserPage userPage = this.userService.findPageByRealm(realm.id(), trimmedQuery, page, size);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("userPage", userPage);
		model.addAttribute("searchQuery", trimmedQuery);
		model.addAttribute("smtpEnabled", this.realmSmtpService.getOrDefaults(realm.id()).enabled());
		return "pages/admin/users/list";
	}

	@GetMapping("/new")
	public String createForm(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		this.support.populateCreateModel(model, realm, authentication, csrfToken, "", "", "", "", null);
		return "pages/admin/users/create";
	}

	@PostMapping
	public String create(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "username", defaultValue = "") String username,
			@RequestParam(name = "email", defaultValue = "") String email,
			@RequestParam(name = "firstName", defaultValue = "") String firstName,
			@RequestParam(name = "lastName", defaultValue = "") String lastName,
			@RequestParam(name = "password", defaultValue = "") String password,
			@RequestParam(name = "confirmPassword", defaultValue = "") String confirmPassword,
			@RequestHeader(name = AdminUserViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		String trimmedUsername = username.trim();
		String trimmedEmail = email.trim();
		String trimmedFirstName = firstName.trim();
		String trimmedLastName = lastName.trim();

		boolean passwordProvided = !password.isEmpty() || !confirmPassword.isEmpty();
		if (passwordProvided) {
			String passwordError = this.support.validatePasswordInput(realm, password, confirmPassword);
			if (passwordError != null) {
				response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
				this.support.populateCreateModel(model, realm, authentication, csrfToken,
						trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName, passwordError);
				return AdminUserViewSupport.isHtmxRequest(hxRequest)
						? "pages/admin/users/createForm"
						: "pages/admin/users/create";
			}
		}

		try {
			if (passwordProvided) {
				this.credentialService.validatePassword(realm.id(), password);
			}
			User created = this.userService.create(
					realm.id(), trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName);
			if (passwordProvided) {
				this.credentialService.setPassword(realm.id(), created.id(), password);
			}
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.USER_CREATED, "USER",
					created.id().toString(), request, created.username());
			String redirectTarget = "/admin/realms/" + realm.name() + "/users/" + created.id();
			if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
				response.setHeader(AdminUserViewSupport.HX_REDIRECT_HEADER, redirectTarget);
				this.support.populateCreateModel(model, realm, authentication, csrfToken, "", "", "", "", null);
				return "pages/admin/users/createForm";
			}
			return "redirect:" + redirectTarget;
		}
		catch (UserAlreadyExistsException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.support.resolveDuplicateError(realm.id(), trimmedUsername, trimmedEmail);
			this.support.populateCreateModel(model, realm, authentication, csrfToken,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName, errorMessage);
			return AdminUserViewSupport.isHtmxRequest(hxRequest)
					? "pages/admin/users/createForm"
					: "pages/admin/users/create";
		}
		catch (PasswordPolicyViolationException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.support.resolvePasswordPolicyError(ex);
			this.support.populateCreateModel(model, realm, authentication, csrfToken,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName, errorMessage);
			return AdminUserViewSupport.isHtmxRequest(hxRequest)
					? "pages/admin/users/createForm"
					: "pages/admin/users/create";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.support.resolveCreateValidationError(trimmedUsername, ex);
			this.support.populateCreateModel(model, realm, authentication, csrfToken,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName, errorMessage);
			return AdminUserViewSupport.isHtmxRequest(hxRequest)
					? "pages/admin/users/createForm"
					: "pages/admin/users/create";
		}
	}

	@GetMapping("/{id}")
	public String detail(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam(name = "tab", defaultValue = "details") String tab,
			@RequestParam(name = "historyPage", defaultValue = "0") int historyPage,
			@RequestParam(name = "historySize", defaultValue = "20") int historySize,
			@RequestParam(name = "groupQ", defaultValue = "") String groupQuery,
			@RequestParam(name = "groupPage", defaultValue = "0") int groupPage,
			@RequestParam(name = "groupSize", defaultValue = "25") int groupSize,
			@RequestParam(name = "roleQ", defaultValue = "") String roleQuery,
			@RequestParam(name = "rolePage", defaultValue = "0") int rolePage,
			@RequestParam(name = "roleSize", defaultValue = "25") int roleSize,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		User user = this.support.getUserOrNotFound(realm, userId);
		AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
		this.support.populateDetailView(
				model, layout, realm, user, tab,
				historyPage, historySize, groupQuery, groupPage, groupSize, roleQuery, rolePage, roleSize);
		return "pages/admin/users/detail";
	}

	@PostMapping("/{id}/send-verification-email")
	public String sendVerificationEmail(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		User user = this.support.getUserOrNotFound(realm, userId);
		String baseUrl = this.publicUrl.baseUrl();
		boolean sent = this.registrationService.sendVerificationEmail(realm, user, baseUrl);
		String message = sent
				? this.localizer.text("admin.users.status.verificationSent")
				: this.localizer.text("admin.users.error.verificationNotSent");
		redirectAttributes.addFlashAttribute("verificationStatusMessage", message);
		return "redirect:/admin/realms/" + realm.name() + "/users/" + user.id();
	}

	@PostMapping("/{id}")
	public String updateProfile(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam(name = "email", defaultValue = "") String email,
			@RequestParam(name = "firstName", defaultValue = "") String firstName,
			@RequestParam(name = "lastName", defaultValue = "") String lastName,
			@RequestHeader(name = AdminUserViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		User existing = this.support.getUserOrNotFound(realm, userId);
		String trimmedEmail = email.trim();
		String trimmedFirstName = firstName.trim();
		String trimmedLastName = lastName.trim();

		try {
			User updated = this.userService.updateProfile(
					realm.id(), existing.id(), trimmedEmail, trimmedFirstName, trimmedLastName);
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.USER_UPDATED, "USER",
					updated.id().toString(), request, updated.username());
			String statusMessage = this.localizer.text("admin.users.status.updated");
			if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", updated);
				model.addAttribute("email", AdminUserViewSupport.emptyIfNull(updated.email()));
				model.addAttribute("firstName", AdminUserViewSupport.emptyIfNull(updated.firstName()));
				model.addAttribute("lastName", AdminUserViewSupport.emptyIfNull(updated.lastName()));
				model.addAttribute("editErrorMessage", null);
				model.addAttribute("editStatusMessage", statusMessage);
				return "pages/admin/users/editForm";
			}
			redirectAttributes.addFlashAttribute("editStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/users/" + updated.id();
		}
		catch (UserNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found: " + userId, ex);
		}
		catch (UserAlreadyExistsException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.localizer.text(
					"admin.users.error.emailAlreadyExists", trimmedEmail.toLowerCase(Locale.ROOT));
			return renderUpdateProfileError(
					realm, existing, trimmedEmail, trimmedFirstName, trimmedLastName,
					errorMessage, hxRequest, authentication, csrfToken, model);
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.localizer.text("admin.users.error.emailInvalid");
			return renderUpdateProfileError(
					realm, existing, trimmedEmail, trimmedFirstName, trimmedLastName,
					errorMessage, hxRequest, authentication, csrfToken, model);
		}
	}

	@PostMapping("/{id}/status")
	public String setEnabled(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam("enabled") boolean enabled,
			@RequestParam(name = "view", defaultValue = "detail") String view,
			@RequestHeader(name = AdminUserViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		User existing = this.support.getUserOrNotFound(realm, userId);
		try {
			User updated = this.userService.setEnabled(realm.id(), existing.id(), enabled);
			if (!updated.enabled()) {
				this.userSessionService.revokeAllUserSessions(realm.id(), updated.id());
			}
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					updated.enabled() ? AuditAction.USER_ENABLED : AuditAction.USER_DISABLED,
					"USER",
					updated.id().toString(),
					request,
					updated.username()
			);
			String statusMessage = this.localizer.text(
					updated.enabled() ? "admin.users.status.enabled" : "admin.users.status.disabled"
			);
			if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", updated);
				if ("row".equals(view)) {
					return "pages/admin/users/row";
				}
				model.addAttribute("statusUpdateMessage", statusMessage);
				return "pages/admin/users/statusSection";
			}
			if ("row".equals(view)) {
				return "redirect:/admin/realms/" + realm.name() + "/users";
			}
			redirectAttributes.addFlashAttribute("statusUpdateMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/users/" + updated.id();
		}
		catch (UserNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found: " + userId, ex);
		}
	}

	@PostMapping("/{id}/unlock")
	public String unlock(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestHeader(name = AdminUserViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		User existing = this.support.getUserOrNotFound(realm, userId);
		try {
			User updated = this.userService.unlock(realm.id(), existing.id());
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.USER_UNLOCKED,
					"USER",
					updated.id().toString(),
					request,
					updated.username()
			);
			String statusMessage = this.localizer.text("admin.users.status.unlocked");
			if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", updated);
				model.addAttribute("statusUpdateMessage", statusMessage);
				return "pages/admin/users/statusSection";
			}
			redirectAttributes.addFlashAttribute("statusUpdateMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/users/" + updated.id();
		}
		catch (UserNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found: " + userId, ex);
		}
	}

	@DeleteMapping("/{id}")
	public String delete(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestHeader(name = AdminUserViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		return performDelete(realmName, userId, hxRequest, authentication, csrfToken, request, response, model);
	}

	@PostMapping("/{id}/delete")
	public String deleteViaPost(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestHeader(name = AdminUserViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		return performDelete(realmName, userId, hxRequest, authentication, csrfToken, request, response, model);
	}

	private String performDelete(
			String realmName,
			UUID userId,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		User existing = this.support.getUserOrNotFound(realm, userId);
		try {
			this.userService.delete(realm.id(), existing.id());
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.USER_DELETED, "USER",
					existing.id().toString(), request, existing.username());
			String redirectTarget = "/admin/realms/" + realm.name() + "/users";
			if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
				response.setHeader(AdminUserViewSupport.HX_REDIRECT_HEADER, redirectTarget);
				AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", existing);
				model.addAttribute("deleteErrorMessage", null);
				return "pages/admin/users/dangerSection";
			}
			return "redirect:" + redirectTarget;
		}
		catch (UserNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found: " + userId, ex);
		}
	}

	private String renderUpdateProfileError(
			Realm realm,
			User existing,
			String trimmedEmail,
			String trimmedFirstName,
			String trimmedLastName,
			String errorMessage,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
		if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
			model.addAttribute("layout", layout);
			model.addAttribute("realm", realm);
			model.addAttribute("user", existing);
			model.addAttribute("email", trimmedEmail);
			model.addAttribute("firstName", trimmedFirstName);
			model.addAttribute("lastName", trimmedLastName);
			model.addAttribute("editErrorMessage", errorMessage);
			model.addAttribute("editStatusMessage", null);
			return "pages/admin/users/editForm";
		}
		this.support.populateDetailModel(model, layout, realm, existing, "details", false,
				trimmedEmail, trimmedFirstName, trimmedLastName,
				errorMessage, null, null, null, null, null);
		return "pages/admin/users/detail";
	}

}
