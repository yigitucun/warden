package com.yigitucun.warden.admin.web;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.credential.application.PasswordPolicyViolationException;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleNotFoundException;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.session.application.UserSessionNotFoundException;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.session.domain.UserSession;
import com.yigitucun.warden.user.application.UserAlreadyExistsException;
import com.yigitucun.warden.user.application.UserNotFoundException;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenLocalizer;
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

	private static final String HX_REQUEST_HEADER = "HX-Request";
	private static final String HX_REDIRECT_HEADER = "HX-Redirect";

	private final RealmService realmService;
	private final UserService userService;
	private final CredentialService credentialService;
	private final RoleService roleService;
	private final UserSessionService userSessionService;
	private final TotpMfaService totpMfaService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminUserController(
			RealmService realmService,
			UserService userService,
			CredentialService credentialService,
			RoleService roleService,
			UserSessionService userSessionService,
			TotpMfaService totpMfaService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.userService = userService;
		this.credentialService = credentialService;
		this.roleService = roleService;
		this.userSessionService = userSessionService;
		this.totpMfaService = totpMfaService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	@GetMapping
	public String list(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
		List<User> users = this.userService.findAllByRealm(realm.id());
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("users", users);
		return "pages/admin/users/list";
	}

	@GetMapping("/new")
	public String createForm(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		populateCreateModel(model, realm, authentication, csrfToken, "", "", "", "", null);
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
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		String trimmedUsername = username.trim();
		String trimmedEmail = email.trim();
		String trimmedFirstName = firstName.trim();
		String trimmedLastName = lastName.trim();

		boolean passwordProvided = !password.isEmpty() || !confirmPassword.isEmpty();
		if (passwordProvided) {
			String passwordError = validatePasswordInput(realm, password, confirmPassword);
			if (passwordError != null) {
				response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
				populateCreateModel(model, realm, authentication, csrfToken,
						trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName, passwordError);
				return isHtmxRequest(hxRequest) ? "pages/admin/users/createForm" : "pages/admin/users/create";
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
					realm.id(), authentication, AuditAction.USER_CREATED, "USER", created.id().toString(), request, created.username());
			String redirectTarget = "/admin/realms/" + realm.name() + "/users/" + created.id();
			if (isHtmxRequest(hxRequest)) {
				response.setHeader(HX_REDIRECT_HEADER, redirectTarget);
				populateCreateModel(model, realm, authentication, csrfToken, "", "", "", "", null);
				return "pages/admin/users/createForm";
			}
			return "redirect:" + redirectTarget;
		}
		catch (UserAlreadyExistsException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = resolveDuplicateError(realm.id(), trimmedUsername, trimmedEmail);
			populateCreateModel(model, realm, authentication, csrfToken,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName, errorMessage);
			return isHtmxRequest(hxRequest) ? "pages/admin/users/createForm" : "pages/admin/users/create";
		}
		catch (PasswordPolicyViolationException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolvePasswordPolicyError(ex);
			populateCreateModel(model, realm, authentication, csrfToken,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName, errorMessage);
			return isHtmxRequest(hxRequest) ? "pages/admin/users/createForm" : "pages/admin/users/create";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveCreateValidationError(trimmedUsername, ex);
			populateCreateModel(model, realm, authentication, csrfToken,
					trimmedUsername, trimmedEmail, trimmedFirstName, trimmedLastName, errorMessage);
			return isHtmxRequest(hxRequest) ? "pages/admin/users/createForm" : "pages/admin/users/create";
		}
	}

	@GetMapping("/{id}")
	public String detail(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		User user = getUserOrNotFound(realm, userId);
		AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
		boolean hasPassword = this.credentialService.hasPassword(realm.id(), user.id());

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("user", user);
		model.addAttribute("hasPassword", hasPassword);
		model.addAttribute("mfaEnabled", this.totpMfaService.isMfaEnabled(realm.id(), user.id()));
		populateRoleAttributes(model, realm, user);
		model.addAttribute("activeSessions", this.userSessionService.findActiveByUser(realm.id(), user.id()));
		model.addAttribute("email", emptyIfNull(user.email()));
		model.addAttribute("firstName", emptyIfNull(user.firstName()));
		model.addAttribute("lastName", emptyIfNull(user.lastName()));
		if (!model.containsAttribute("editErrorMessage")) {
			model.addAttribute("editErrorMessage", null);
		}
		if (!model.containsAttribute("editStatusMessage")) {
			model.addAttribute("editStatusMessage", null);
		}
		if (!model.containsAttribute("passwordErrorMessage")) {
			model.addAttribute("passwordErrorMessage", null);
		}
		if (!model.containsAttribute("passwordStatusMessage")) {
			model.addAttribute("passwordStatusMessage", null);
		}
		if (!model.containsAttribute("mfaStatusMessage")) {
			model.addAttribute("mfaStatusMessage", null);
		}
		if (!model.containsAttribute("rolesErrorMessage")) {
			model.addAttribute("rolesErrorMessage", null);
		}
		if (!model.containsAttribute("rolesStatusMessage")) {
			model.addAttribute("rolesStatusMessage", null);
		}
		if (!model.containsAttribute("sessionsStatusMessage")) {
			model.addAttribute("sessionsStatusMessage", null);
		}
		if (!model.containsAttribute("statusUpdateMessage")) {
			model.addAttribute("statusUpdateMessage", null);
		}
		if (!model.containsAttribute("deleteErrorMessage")) {
			model.addAttribute("deleteErrorMessage", null);
		}
		return "pages/admin/users/detail";
	}

	@PostMapping("/{id}")
	public String updateProfile(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam(name = "email", defaultValue = "") String email,
			@RequestParam(name = "firstName", defaultValue = "") String firstName,
			@RequestParam(name = "lastName", defaultValue = "") String lastName,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		User existing = getUserOrNotFound(realm, userId);
		String trimmedEmail = email.trim();
		String trimmedFirstName = firstName.trim();
		String trimmedLastName = lastName.trim();

		try {
			User updated = this.userService.updateProfile(
					realm.id(), existing.id(), trimmedEmail, trimmedFirstName, trimmedLastName);
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.USER_UPDATED, "USER", updated.id().toString(), request, updated.username());
			String statusMessage = this.localizer.text("admin.users.status.updated");
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", updated);
				model.addAttribute("email", emptyIfNull(updated.email()));
				model.addAttribute("firstName", emptyIfNull(updated.firstName()));
				model.addAttribute("lastName", emptyIfNull(updated.lastName()));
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
			AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
			if (isHtmxRequest(hxRequest)) {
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
			populateDetailModel(model, layout, realm, existing,
					this.credentialService.hasPassword(realm.id(), existing.id()),
					trimmedEmail, trimmedFirstName, trimmedLastName,
					errorMessage, null, null, null, null, null);
			return "pages/admin/users/detail";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.localizer.text("admin.users.error.emailInvalid");
			AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
			if (isHtmxRequest(hxRequest)) {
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
			populateDetailModel(model, layout, realm, existing,
					this.credentialService.hasPassword(realm.id(), existing.id()),
					trimmedEmail, trimmedFirstName, trimmedLastName,
					errorMessage, null, null, null, null, null);
			return "pages/admin/users/detail";
		}
	}

	@PostMapping("/{id}/status")
	public String setEnabled(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam("enabled") boolean enabled,
			@RequestParam(name = "view", defaultValue = "detail") String view,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		User existing = getUserOrNotFound(realm, userId);
		try {
			User updated = this.userService.setEnabled(realm.id(), existing.id(), enabled);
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
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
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
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		User existing = getUserOrNotFound(realm, userId);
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
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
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

	@PostMapping("/{id}/sessions/{sessionId}/revoke")
	public String revokeUserSession(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@PathVariable("sessionId") UUID sessionId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		User existing = getUserOrNotFound(realm, userId);
		try {
			UserSession revoked = this.userSessionService.revokeSession(realm.id(), sessionId);
			if (!revoked.userId().equals(existing.id())) {
				throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Session not found for user: " + sessionId);
			}
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.SESSION_REVOKED,
					"SESSION",
					revoked.id().toString(),
					request,
					existing.username()
			);
			String statusMessage = this.localizer.text("admin.users.detail.sessions.revokedOne");
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", existing);
				model.addAttribute("activeSessions", this.userSessionService.findActiveByUser(realm.id(), existing.id()));
				model.addAttribute("sessionsStatusMessage", statusMessage);
				return "pages/admin/users/sessionsSection";
			}
			redirectAttributes.addFlashAttribute("sessionsStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/users/" + existing.id();
		}
		catch (UserSessionNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Session not found: " + sessionId, ex);
		}
	}

	@PostMapping("/{id}/sessions/revoke-all")
	public String revokeAllUserSessions(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		User existing = getUserOrNotFound(realm, userId);
		this.userSessionService.revokeAllUserSessions(realm.id(), existing.id());
		this.auditLogService.recordForActor(
				realm.id(),
				authentication,
				AuditAction.USER_SESSIONS_REVOKED,
				"USER",
				existing.id().toString(),
				request,
				existing.username()
		);
		String statusMessage = this.localizer.text("admin.users.detail.sessions.revokedAll");
		if (isHtmxRequest(hxRequest)) {
			AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
			model.addAttribute("layout", layout);
			model.addAttribute("realm", realm);
			model.addAttribute("user", existing);
			model.addAttribute("activeSessions", this.userSessionService.findActiveByUser(realm.id(), existing.id()));
			model.addAttribute("sessionsStatusMessage", statusMessage);
			return "pages/admin/users/sessionsSection";
		}
		redirectAttributes.addFlashAttribute("sessionsStatusMessage", statusMessage);
		return "redirect:/admin/realms/" + realm.name() + "/users/" + existing.id();
	}

	@PostMapping("/{id}/mfa/reset")
	public String resetMfa(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		User existing = getUserOrNotFound(realm, userId);
		this.totpMfaService.disableMfa(realm.id(), existing.id());
		this.auditLogService.recordForActor(
				realm.id(),
				authentication,
				AuditAction.MFA_RESET_BY_ADMIN,
				"USER",
				existing.id().toString(),
				request,
				existing.username()
		);
		String statusMessage = this.localizer.text("admin.users.status.mfaReset");
		if (isHtmxRequest(hxRequest)) {
			AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
			model.addAttribute("layout", layout);
			model.addAttribute("realm", realm);
			model.addAttribute("user", existing);
			model.addAttribute("mfaEnabled", false);
			model.addAttribute("mfaStatusMessage", statusMessage);
			return "pages/admin/users/mfaSection";
		}
		redirectAttributes.addFlashAttribute("mfaStatusMessage", statusMessage);
		return "redirect:/admin/realms/" + realm.name() + "/users/" + existing.id();
	}

	@PostMapping("/{id}/password")
	public String resetPassword(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam(name = "password", defaultValue = "") String password,
			@RequestParam(name = "confirmPassword", defaultValue = "") String confirmPassword,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		User existing = getUserOrNotFound(realm, userId);

		String validationError = validatePasswordInput(realm, password, confirmPassword);
		if (validationError != null) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			return renderPasswordError(realm, existing, validationError, hxRequest, authentication, csrfToken, model);
		}

		try {
			this.credentialService.setPassword(realm.id(), existing.id(), password);
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.USER_PASSWORD_RESET, "USER", existing.id().toString(), request, existing.username());
			String statusMessage = this.localizer.text("admin.users.status.passwordUpdated");
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", existing);
				model.addAttribute("hasPassword", true);
				model.addAttribute("passwordErrorMessage", null);
				model.addAttribute("passwordStatusMessage", statusMessage);
				return "pages/admin/users/passwordSection";
			}
			redirectAttributes.addFlashAttribute("passwordStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/users/" + existing.id();
		}
		catch (UserNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found: " + userId, ex);
		}
		catch (PasswordPolicyViolationException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolvePasswordPolicyError(ex);
			return renderPasswordError(realm, existing, errorMessage, hxRequest, authentication, csrfToken, model);
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.localizer.text(
					"admin.users.error.passwordLength",
					realm.passwordMinLength(),
					CredentialService.MAX_PASSWORD_LENGTH
			);
			return renderPasswordError(realm, existing, errorMessage, hxRequest, authentication, csrfToken, model);
		}
	}

	@PostMapping("/{id}/roles")
	public String assignRole(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam("roleId") UUID roleId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		User existing = getUserOrNotFound(realm, userId);
		try {
			Role role = this.roleService.getById(realm.id(), roleId);
			this.roleService.assignRoleToUser(realm.id(), existing.id(), role.id());
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.USER_ROLE_ASSIGNED, "USER", existing.id().toString(), request, role.name());
			String statusMessage = this.localizer.text("admin.users.detail.roles.assigned", role.name());
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", existing);
				populateRoleAttributes(model, realm, existing);
				model.addAttribute("rolesErrorMessage", null);
				model.addAttribute("rolesStatusMessage", statusMessage);
				return "pages/admin/users/rolesSection";
			}
			redirectAttributes.addFlashAttribute("rolesStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/users/" + existing.id();
		}
		catch (UserNotFoundException | RoleNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
	}

	@DeleteMapping("/{id}/roles/{roleId}")
	public String removeRole(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@PathVariable("roleId") UUID roleId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRemoveRole(realmName, userId, roleId, hxRequest, authentication, csrfToken, request, redirectAttributes, model);
	}

	@PostMapping("/{id}/roles/{roleId}/delete")
	public String removeRoleViaPost(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@PathVariable("roleId") UUID roleId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRemoveRole(realmName, userId, roleId, hxRequest, authentication, csrfToken, request, redirectAttributes, model);
	}

	private String performRemoveRole(
			String realmName,
			UUID userId,
			UUID roleId,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		User existing = getUserOrNotFound(realm, userId);
		try {
			Role role = this.roleService.getById(realm.id(), roleId);
			this.roleService.removeRoleFromUser(realm.id(), existing.id(), role.id());
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.USER_ROLE_REVOKED, "USER", existing.id().toString(), request, role.name());
			String statusMessage = this.localizer.text("admin.users.detail.roles.removed", role.name());
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", existing);
				populateRoleAttributes(model, realm, existing);
				model.addAttribute("rolesErrorMessage", null);
				model.addAttribute("rolesStatusMessage", statusMessage);
				return "pages/admin/users/rolesSection";
			}
			redirectAttributes.addFlashAttribute("rolesStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/users/" + existing.id();
		}
		catch (UserNotFoundException | RoleNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
	}

	@DeleteMapping("/{id}")
	public String delete(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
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
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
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
		Realm realm = getRealmOrNotFound(realmName);
		User existing = getUserOrNotFound(realm, userId);
		try {
			this.userService.delete(realm.id(), existing.id());
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.USER_DELETED, "USER", existing.id().toString(), request, existing.username());
			String redirectTarget = "/admin/realms/" + realm.name() + "/users";
			if (isHtmxRequest(hxRequest)) {
				response.setHeader(HX_REDIRECT_HEADER, redirectTarget);
				AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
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

	private String renderPasswordError(
			Realm realm,
			User user,
			String errorMessage,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
		boolean hasPassword = this.credentialService.hasPassword(realm.id(), user.id());
		if (isHtmxRequest(hxRequest)) {
			model.addAttribute("layout", layout);
			model.addAttribute("realm", realm);
			model.addAttribute("user", user);
			model.addAttribute("hasPassword", hasPassword);
			model.addAttribute("passwordErrorMessage", errorMessage);
			model.addAttribute("passwordStatusMessage", null);
			return "pages/admin/users/passwordSection";
		}
		populateDetailModel(model, layout, realm, user, hasPassword,
				emptyIfNull(user.email()), emptyIfNull(user.firstName()), emptyIfNull(user.lastName()),
				null, null, errorMessage, null, null, null);
		return "pages/admin/users/detail";
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private User getUserOrNotFound(Realm realm, UUID userId) {
		return this.userService.findById(realm.id(), userId)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found: " + userId));
	}

	private void populateCreateModel(
			Model model,
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			String username,
			String email,
			String firstName,
			String lastName,
			String errorMessage
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("username", username);
		model.addAttribute("email", email);
		model.addAttribute("firstName", firstName);
		model.addAttribute("lastName", lastName);
		model.addAttribute("errorMessage", errorMessage);
	}

	private void populateDetailModel(
			Model model,
			AdminLayoutModel layout,
			Realm realm,
			User user,
			boolean hasPassword,
			String email,
			String firstName,
			String lastName,
			String editErrorMessage,
			String editStatusMessage,
			String passwordErrorMessage,
			String passwordStatusMessage,
			String statusUpdateMessage,
			String deleteErrorMessage
	) {
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("user", user);
		model.addAttribute("hasPassword", hasPassword);
		model.addAttribute("mfaEnabled", this.totpMfaService.isMfaEnabled(realm.id(), user.id()));
		model.addAttribute("mfaStatusMessage", null);
		populateRoleAttributes(model, realm, user);
		model.addAttribute("rolesErrorMessage", null);
		model.addAttribute("rolesStatusMessage", null);
		model.addAttribute("activeSessions", this.userSessionService.findActiveByUser(realm.id(), user.id()));
		model.addAttribute("sessionsStatusMessage", null);
		model.addAttribute("email", email);
		model.addAttribute("firstName", firstName);
		model.addAttribute("lastName", lastName);
		model.addAttribute("editErrorMessage", editErrorMessage);
		model.addAttribute("editStatusMessage", editStatusMessage);
		model.addAttribute("passwordErrorMessage", passwordErrorMessage);
		model.addAttribute("passwordStatusMessage", passwordStatusMessage);
		model.addAttribute("statusUpdateMessage", statusUpdateMessage);
		model.addAttribute("deleteErrorMessage", deleteErrorMessage);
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

	private String resolveDuplicateError(UUID realmId, String trimmedUsername, String trimmedEmail) {
		if (!trimmedUsername.isEmpty() && this.userService.findByUsername(realmId, trimmedUsername).isPresent()) {
			return this.localizer.text("admin.users.error.usernameAlreadyExists", trimmedUsername);
		}
		if (!trimmedEmail.isEmpty()) {
			String normalizedEmail = trimmedEmail.toLowerCase(Locale.ROOT);
			if (this.userService.findByEmail(realmId, normalizedEmail).isPresent()) {
				return this.localizer.text("admin.users.error.emailAlreadyExists", normalizedEmail);
			}
		}
		return this.localizer.text("admin.users.error.alreadyExists");
	}

	private String resolveCreateValidationError(String trimmedUsername, IllegalArgumentException ex) {
		if (trimmedUsername.isEmpty()) {
			return this.localizer.text("admin.users.error.usernameRequired");
		}
		String message = ex.getMessage();
		if (message != null && message.toLowerCase(Locale.ROOT).contains("email")) {
			return this.localizer.text("admin.users.error.emailInvalid");
		}
		return this.localizer.text("admin.users.error.usernameInvalid");
	}

	private void populateRoleAttributes(Model model, Realm realm, User user) {
		List<Role> assignedRoles = this.roleService.findRolesByUser(realm.id(), user.id());
		Set<UUID> assignedIds = assignedRoles.stream().map(Role::id).collect(Collectors.toSet());
		List<Role> availableRoles = this.roleService.findAllByRealm(realm.id()).stream()
				.filter(role -> !assignedIds.contains(role.id()))
				.toList();
		model.addAttribute("assignedRoles", assignedRoles);
		model.addAttribute("availableRoles", availableRoles);
	}

	private static String emptyIfNull(String value) {
		return value != null ? value : "";
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
