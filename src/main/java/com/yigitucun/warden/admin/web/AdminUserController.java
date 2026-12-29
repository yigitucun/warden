package com.yigitucun.warden.admin.web;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import com.yigitucun.warden.audit.application.AuditLogPage;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.credential.application.PasswordPolicyViolationException;
import com.yigitucun.warden.group.application.GroupNotFoundException;
import com.yigitucun.warden.group.application.GroupPage;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.application.InheritedUserRole;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.idp.application.FederatedIdentityService;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.FederatedIdentity;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.registration.application.RegistrationService;
import com.yigitucun.warden.role.application.RoleNotFoundException;
import com.yigitucun.warden.role.application.RolePage;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.session.application.UserSessionNotFoundException;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.session.domain.UserSession;
import com.yigitucun.warden.user.application.UserAlreadyExistsException;
import com.yigitucun.warden.user.application.UserNotFoundException;
import com.yigitucun.warden.user.application.UserPage;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenLocalizer;
import com.yigitucun.warden.web.WardenToastHeaders;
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

	private static final String HX_REQUEST_HEADER = "HX-Request";
	private static final String HX_REDIRECT_HEADER = "HX-Redirect";

	private static final Set<String> VALID_DETAIL_TABS = Set.of(
			"details", "sessions", "history", "raw-json", "groups", "roles", "security", "connected-accounts"
	);
	private static final int DEFAULT_HISTORY_PAGE_SIZE = 20;

	private final RealmService realmService;
	private final UserService userService;
	private final CredentialService credentialService;
	private final RoleService roleService;
	private final GroupService groupService;
	private final UserSessionService userSessionService;
	private final TotpMfaService totpMfaService;
	private final TrustedDeviceService trustedDeviceService;
	private final PasskeyService passkeyService;
	private final FederatedIdentityService federatedIdentityService;
	private final IdentityProviderService identityProviderService;
	private final RealmSmtpService realmSmtpService;
	private final RegistrationService registrationService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;
	private final WardenPublicUrl publicUrl;

	public AdminUserController(
			RealmService realmService,
			UserService userService,
			CredentialService credentialService,
			RoleService roleService,
			GroupService groupService,
			UserSessionService userSessionService,
			TotpMfaService totpMfaService,
			TrustedDeviceService trustedDeviceService,
			PasskeyService passkeyService,
			FederatedIdentityService federatedIdentityService,
			IdentityProviderService identityProviderService,
			RealmSmtpService realmSmtpService,
			RegistrationService registrationService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer,
			WardenPublicUrl publicUrl
	) {
		this.realmService = realmService;
		this.userService = userService;
		this.credentialService = credentialService;
		this.roleService = roleService;
		this.groupService = groupService;
		this.userSessionService = userSessionService;
		this.totpMfaService = totpMfaService;
		this.trustedDeviceService = trustedDeviceService;
		this.passkeyService = passkeyService;
		this.federatedIdentityService = federatedIdentityService;
		this.identityProviderService = identityProviderService;
		this.realmSmtpService = realmSmtpService;
		this.registrationService = registrationService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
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
		Realm realm = getRealmOrNotFound(realmName);
		AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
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
		Realm realm = getRealmOrNotFound(realmName);
		User user = getUserOrNotFound(realm, userId);
		AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
		String activeTab = normalizeTab(tab);
		boolean smtpEnabled = this.realmSmtpService.getOrDefaults(realm.id()).enabled();

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("user", user);
		model.addAttribute("activeTab", activeTab);
		model.addAttribute("smtpEnabled", smtpEnabled);
		model.addAttribute("hasPassword", false);
		model.addAttribute("mfaEnabled", false);
		model.addAttribute("passkeys", List.of());
		model.addAttribute("groupPage", null);
		model.addAttribute("groupSearchQuery", "");
		model.addAttribute("rolePage", null);
		model.addAttribute("roleSearchQuery", "");
		model.addAttribute("inheritedOnlyRoles", List.of());
		model.addAttribute("inheritedSourcesByRoleId", Map.of());
		model.addAttribute("activeSessions", List.of());
		model.addAttribute("trustedDevices", List.of());
		model.addAttribute("connectedAccounts", List.of());
		model.addAttribute("historyPage", null);
		model.addAttribute("rawJson", "{}");
		model.addAttribute("email", emptyIfNull(user.email()));
		model.addAttribute("firstName", emptyIfNull(user.firstName()));
		model.addAttribute("lastName", emptyIfNull(user.lastName()));

		switch (activeTab) {
			case "sessions" -> {
				model.addAttribute("activeSessions", this.userSessionService.findActiveByUser(realm.id(), user.id()));
				model.addAttribute("trustedDevices", this.trustedDeviceService.listActiveDevices(realm.id(), user.id()));
			}
			case "history" -> model.addAttribute("historyPage", this.auditLogService.findPageByRealmAndUser(
					realm.id(), user.id(), user.username(), historyPage,
					historySize > 0 ? historySize : DEFAULT_HISTORY_PAGE_SIZE));
			case "raw-json" -> {
				boolean hasPassword = this.credentialService.hasPassword(realm.id(), user.id());
				boolean mfaEnabled = this.totpMfaService.isMfaEnabled(realm.id(), user.id());
				List<String> effectiveRoleNames = this.groupService.findEffectiveRoleNamesByUser(realm.id(), user.id());
				List<String> groupNames = this.groupService.findGroupNamesByUser(realm.id(), user.id());
				List<AdminConnectedAccountView> connectedAccounts = loadConnectedAccounts(realm, user);
				model.addAttribute("hasPassword", hasPassword);
				model.addAttribute("mfaEnabled", mfaEnabled);
				model.addAttribute("connectedAccounts", connectedAccounts);
				model.addAttribute("rawJson", buildRawUserJson(
						realm, user, hasPassword, mfaEnabled, effectiveRoleNames, groupNames, connectedAccounts));
			}
			case "groups" -> populateGroupAttributes(model, realm, user, groupQuery, groupPage, groupSize);
			case "roles" -> populateRoleAttributes(model, realm, user, roleQuery, rolePage, roleSize);
			case "security" -> {
				model.addAttribute("hasPassword", this.credentialService.hasPassword(realm.id(), user.id()));
				model.addAttribute("mfaEnabled", this.totpMfaService.isMfaEnabled(realm.id(), user.id()));
				model.addAttribute("passkeys", this.passkeyService.listPasskeys(realm.id(), user.id()));
			}
			case "connected-accounts" -> model.addAttribute("connectedAccounts", loadConnectedAccounts(realm, user));
			default -> {
				// "details" tab only renders user profile & status fields already loaded above.
			}
		}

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
		if (!model.containsAttribute("groupsErrorMessage")) {
			model.addAttribute("groupsErrorMessage", null);
		}
		if (!model.containsAttribute("groupsStatusMessage")) {
			model.addAttribute("groupsStatusMessage", null);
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
		if (!model.containsAttribute("trustedDevicesStatusMessage")) {
			model.addAttribute("trustedDevicesStatusMessage", null);
		}
		if (!model.containsAttribute("statusUpdateMessage")) {
			model.addAttribute("statusUpdateMessage", null);
		}
		if (!model.containsAttribute("verificationStatusMessage")) {
			model.addAttribute("verificationStatusMessage", null);
		}
		if (!model.containsAttribute("deleteErrorMessage")) {
			model.addAttribute("deleteErrorMessage", null);
		}
		return "pages/admin/users/detail";
	}

	@PostMapping("/{id}/send-verification-email")
	public String sendVerificationEmail(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		User user = getUserOrNotFound(realm, userId);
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
			populateDetailModel(model, layout, realm, existing, "details", false,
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
			populateDetailModel(model, layout, realm, existing, "details", false,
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
		this.trustedDeviceService.revokeAllDevices(realm.id(), existing.id());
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

	@PostMapping("/{id}/trusted-devices/{deviceId}/revoke")
	public String revokeTrustedDevice(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@PathVariable("deviceId") UUID deviceId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		User existing = getUserOrNotFound(realm, userId);
		boolean revoked = this.trustedDeviceService.revokeDevice(realm.id(), existing.id(), deviceId);
		if (!revoked) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Trusted device not found: " + deviceId);
		}
		this.auditLogService.recordForActor(
				realm.id(),
				authentication,
				AuditAction.TRUSTED_DEVICE_REVOKED,
				"TRUSTED_DEVICE",
				deviceId.toString(),
				request,
				existing.username()
		);
		String statusMessage = this.localizer.text("admin.users.detail.trustedDevices.revokedOne");
		if (isHtmxRequest(hxRequest)) {
			AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
			model.addAttribute("layout", layout);
			model.addAttribute("realm", realm);
			model.addAttribute("user", existing);
			model.addAttribute("trustedDevices", this.trustedDeviceService.listActiveDevices(realm.id(), existing.id()));
			model.addAttribute("trustedDevicesStatusMessage", statusMessage);
			return "pages/admin/users/trustedDevicesSection";
		}
		redirectAttributes.addFlashAttribute("trustedDevicesStatusMessage", statusMessage);
		return "redirect:/admin/realms/" + realm.name() + "/users/" + existing.id() + "?tab=sessions";
	}

	@PostMapping("/{id}/trusted-devices/revoke-all")
	public String revokeAllTrustedDevices(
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
		int count = this.trustedDeviceService.revokeAllDevices(realm.id(), existing.id());
		this.auditLogService.recordForActor(
				realm.id(),
				authentication,
				AuditAction.TRUSTED_DEVICES_REVOKED,
				"USER",
				existing.id().toString(),
				request,
				"count=" + count
		);
		String statusMessage = this.localizer.text("admin.users.detail.trustedDevices.revokedAll");
		if (isHtmxRequest(hxRequest)) {
			AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
			model.addAttribute("layout", layout);
			model.addAttribute("realm", realm);
			model.addAttribute("user", existing);
			model.addAttribute("trustedDevices", List.of());
			model.addAttribute("trustedDevicesStatusMessage", statusMessage);
			return "pages/admin/users/trustedDevicesSection";
		}
		redirectAttributes.addFlashAttribute("trustedDevicesStatusMessage", statusMessage);
		return "redirect:/admin/realms/" + realm.name() + "/users/" + existing.id() + "?tab=sessions";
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
		this.trustedDeviceService.revokeAllDevices(realm.id(), existing.id());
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
			// Admin reset allows override when needed for recovery, while CredentialService still archives history.
			this.credentialService.setPassword(realm.id(), existing.id(), password);
			this.trustedDeviceService.revokeAllDevices(realm.id(), existing.id());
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

	@GetMapping("/{id}/roles")
	public String roles(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		User existing = getUserOrNotFound(realm, userId);
		if (!isHtmxRequest(hxRequest)) {
			return "redirect:" + buildUserRolesDetailUrl(realm.name(), existing.id(), query.trim(), page, size);
		}
		AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("user", existing);
		populateRoleAttributes(model, realm, existing, query, page, size);
		model.addAttribute("rolesErrorMessage", null);
		model.addAttribute("rolesStatusMessage", null);
		return "pages/admin/users/rolesSection";
	}

	@GetMapping("/{id}/roles/candidates")
	public String roleCandidates(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "roleQ", defaultValue = "") String roleQuery,
			@RequestParam(name = "rolePage", defaultValue = "0") int rolePage,
			@RequestParam(name = "roleSize", defaultValue = "25") int roleSize,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		User existing = getUserOrNotFound(realm, userId);
		AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
		String trimmedQuery = query.trim();
		List<Role> candidates = this.roleService.findRoleCandidatesForUser(
				realm.id(),
				existing.id(),
				trimmedQuery,
				RoleService.DEFAULT_CANDIDATE_LIMIT
		);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("user", existing);
		model.addAttribute("candidates", candidates);
		model.addAttribute("candidateQuery", trimmedQuery);
		model.addAttribute("roleSearchQuery", roleQuery.trim());
		model.addAttribute("rolePage", Math.max(rolePage, 0));
		model.addAttribute("roleSize", roleSize <= 0 ? RoleService.DEFAULT_PAGE_SIZE : roleSize);
		model.addAttribute("candidateLimit", RoleService.DEFAULT_CANDIDATE_LIMIT);
		return "pages/admin/users/roleCandidates";
	}

	@PostMapping("/{id}/roles")
	public String assignRole(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam(name = "roleIds", required = false) List<UUID> roleIds,
			@RequestParam(name = "roleId", required = false) UUID roleId,
			@RequestParam(name = "roleQ", defaultValue = "") String roleQuery,
			@RequestParam(name = "rolePage", defaultValue = "0") int rolePage,
			@RequestParam(name = "roleSize", defaultValue = "25") int roleSize,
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
		List<UUID> requestedIds = collectRequestedIds(roleIds, roleId, RoleService.MAX_BULK_ASSIGN_SIZE, "role");
		try {
			List<Role> addedRoles = this.roleService.assignRolesToUser(realm.id(), existing.id(), requestedIds);
			for (Role role : addedRoles) {
				this.auditLogService.recordForActor(
						realm.id(), authentication, AuditAction.USER_ROLE_ASSIGNED, "USER", existing.id().toString(), request, role.name());
			}
			String statusMessage;
			if (addedRoles.size() == 1) {
				statusMessage = this.localizer.text("admin.users.detail.roles.assigned", addedRoles.getFirst().name());
			}
			else if (addedRoles.size() > 1) {
				statusMessage = this.localizer.text("admin.users.detail.roles.assignedBulk", addedRoles.size());
			}
			else {
				statusMessage = this.localizer.text("admin.users.detail.roles.alreadyAssigned");
			}
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", existing);
				populateRoleAttributes(model, realm, existing, roleQuery, rolePage, roleSize);
				model.addAttribute("rolesErrorMessage", null);
				model.addAttribute("rolesStatusMessage", statusMessage);
				return "pages/admin/users/rolesSection";
			}
			redirectAttributes.addFlashAttribute("rolesStatusMessage", statusMessage);
			return "redirect:" + buildUserRolesDetailUrl(realm.name(), existing.id(), roleQuery.trim(), rolePage, roleSize);
		}
		catch (UserNotFoundException | RoleNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		catch (IllegalArgumentException ex) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, ex.getMessage(), ex);
		}
	}

	@GetMapping("/{id}/groups")
	public String groups(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		User existing = getUserOrNotFound(realm, userId);
		if (!isHtmxRequest(hxRequest)) {
			return "redirect:" + buildUserGroupsDetailUrl(realm.name(), existing.id(), query.trim(), page, size);
		}
		AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("user", existing);
		populateGroupAttributes(model, realm, existing, query, page, size);
		model.addAttribute("groupsErrorMessage", null);
		model.addAttribute("groupsStatusMessage", null);
		return "pages/admin/users/groupsSection";
	}

	@GetMapping("/{id}/groups/candidates")
	public String groupCandidates(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "groupQ", defaultValue = "") String groupQuery,
			@RequestParam(name = "groupPage", defaultValue = "0") int groupPage,
			@RequestParam(name = "groupSize", defaultValue = "25") int groupSize,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		User existing = getUserOrNotFound(realm, userId);
		AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
		String trimmedQuery = query.trim();
		List<Group> candidates = this.groupService.findGroupCandidatesForUser(
				realm.id(),
				existing.id(),
				trimmedQuery,
				GroupService.DEFAULT_CANDIDATE_LIMIT
		);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("user", existing);
		model.addAttribute("candidates", candidates);
		model.addAttribute("candidateQuery", trimmedQuery);
		model.addAttribute("groupSearchQuery", groupQuery.trim());
		model.addAttribute("groupPage", Math.max(groupPage, 0));
		model.addAttribute("groupSize", groupSize <= 0 ? GroupService.DEFAULT_PAGE_SIZE : groupSize);
		model.addAttribute("candidateLimit", GroupService.DEFAULT_CANDIDATE_LIMIT);
		return "pages/admin/users/groupCandidates";
	}

	@PostMapping("/{id}/groups")
	public String addGroup(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam(name = "groupIds", required = false) List<UUID> groupIds,
			@RequestParam(name = "groupId", required = false) UUID groupId,
			@RequestParam(name = "groupQ", defaultValue = "") String groupQuery,
			@RequestParam(name = "groupPage", defaultValue = "0") int groupPage,
			@RequestParam(name = "groupSize", defaultValue = "25") int groupSize,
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
		List<UUID> requestedIds = collectRequestedIds(groupIds, groupId, GroupService.MAX_BULK_ASSIGN_SIZE, "group");
		try {
			List<Group> addedGroups = this.groupService.addUserToGroups(realm.id(), existing.id(), requestedIds);
			for (Group group : addedGroups) {
				this.auditLogService.recordForActor(
						realm.id(),
						authentication,
						AuditAction.GROUP_MEMBER_ADDED,
						"GROUP",
						group.id().toString(),
						request,
						group.name() + ": " + existing.username()
				);
			}
			String statusMessage;
			if (addedGroups.size() == 1) {
				statusMessage = this.localizer.text("admin.users.detail.groups.added", addedGroups.getFirst().name());
			}
			else if (addedGroups.size() > 1) {
				statusMessage = this.localizer.text("admin.users.detail.groups.addedBulk", addedGroups.size());
			}
			else {
				statusMessage = this.localizer.text("admin.users.detail.groups.alreadyAssigned");
			}
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", existing);
				populateGroupAttributes(model, realm, existing, groupQuery, groupPage, groupSize);
				model.addAttribute("groupsErrorMessage", null);
				model.addAttribute("groupsStatusMessage", statusMessage);
				return "pages/admin/users/groupsSection";
			}
			redirectAttributes.addFlashAttribute("groupsStatusMessage", statusMessage);
			return "redirect:" + buildUserGroupsDetailUrl(realm.name(), existing.id(), groupQuery.trim(), groupPage, groupSize);
		}
		catch (UserNotFoundException | GroupNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		catch (IllegalArgumentException ex) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, ex.getMessage(), ex);
		}
	}

	@DeleteMapping("/{id}/groups/{groupId}")
	public String removeGroup(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@PathVariable("groupId") UUID groupId,
			@RequestParam(name = "groupQ", defaultValue = "") String groupQuery,
			@RequestParam(name = "groupPage", defaultValue = "0") int groupPage,
			@RequestParam(name = "groupSize", defaultValue = "25") int groupSize,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRemoveGroup(realmName, userId, groupId, groupQuery, groupPage, groupSize, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	@PostMapping("/{id}/groups/{groupId}/delete")
	public String removeGroupViaPost(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@PathVariable("groupId") UUID groupId,
			@RequestParam(name = "groupQ", defaultValue = "") String groupQuery,
			@RequestParam(name = "groupPage", defaultValue = "0") int groupPage,
			@RequestParam(name = "groupSize", defaultValue = "25") int groupSize,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRemoveGroup(realmName, userId, groupId, groupQuery, groupPage, groupSize, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	private String performRemoveGroup(
			String realmName,
			UUID userId,
			UUID groupId,
			String groupQuery,
			int groupPage,
			int groupSize,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		User existing = getUserOrNotFound(realm, userId);
		try {
			Group group = this.groupService.getById(realm.id(), groupId);
			this.groupService.removeMember(realm.id(), group.id(), existing.id());
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.GROUP_MEMBER_REMOVED,
					"GROUP",
					group.id().toString(),
					request,
					group.name() + ": " + existing.username()
			);
			String statusMessage = this.localizer.text("admin.users.detail.groups.removed", group.name());
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", existing);
				populateGroupAttributes(model, realm, existing, groupQuery, groupPage, groupSize);
				model.addAttribute("groupsErrorMessage", null);
				model.addAttribute("groupsStatusMessage", statusMessage);
				return "pages/admin/users/groupsSection";
			}
			redirectAttributes.addFlashAttribute("groupsStatusMessage", statusMessage);
			return "redirect:" + buildUserGroupsDetailUrl(realm.name(), existing.id(), groupQuery.trim(), groupPage, groupSize);
		}
		catch (UserNotFoundException | GroupNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
	}

	@DeleteMapping("/{id}/roles/{roleId}")
	public String removeRole(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@PathVariable("roleId") UUID roleId,
			@RequestParam(name = "roleQ", defaultValue = "") String roleQuery,
			@RequestParam(name = "rolePage", defaultValue = "0") int rolePage,
			@RequestParam(name = "roleSize", defaultValue = "25") int roleSize,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRemoveRole(realmName, userId, roleId, roleQuery, rolePage, roleSize, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	@PostMapping("/{id}/roles/{roleId}/delete")
	public String removeRoleViaPost(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@PathVariable("roleId") UUID roleId,
			@RequestParam(name = "roleQ", defaultValue = "") String roleQuery,
			@RequestParam(name = "rolePage", defaultValue = "0") int rolePage,
			@RequestParam(name = "roleSize", defaultValue = "25") int roleSize,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRemoveRole(realmName, userId, roleId, roleQuery, rolePage, roleSize, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	private String performRemoveRole(
			String realmName,
			UUID userId,
			UUID roleId,
			String roleQuery,
			int rolePage,
			int roleSize,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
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
				WardenToastHeaders.addSuccess(response, statusMessage);
				AdminLayoutModel layout = this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", existing);
				populateRoleAttributes(model, realm, existing, roleQuery, rolePage, roleSize);
				model.addAttribute("rolesErrorMessage", null);
				model.addAttribute("rolesStatusMessage", statusMessage);
				return "pages/admin/users/rolesSection";
			}
			redirectAttributes.addFlashAttribute("rolesStatusMessage", statusMessage);
			return "redirect:" + buildUserRolesDetailUrl(realm.name(), existing.id(), roleQuery.trim(), rolePage, roleSize);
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
		populateDetailModel(model, layout, realm, user, "security", hasPassword,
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
			String activeTab,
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
		model.addAttribute("activeTab", activeTab);
		model.addAttribute("smtpEnabled", this.realmSmtpService.getOrDefaults(realm.id()).enabled());
		model.addAttribute("hasPassword", hasPassword);
		if ("security".equals(activeTab)) {
			model.addAttribute("mfaEnabled", this.totpMfaService.isMfaEnabled(realm.id(), user.id()));
			model.addAttribute("passkeys", this.passkeyService.listPasskeys(realm.id(), user.id()));
		}
		else {
			model.addAttribute("mfaEnabled", false);
			model.addAttribute("passkeys", List.of());
		}
		model.addAttribute("mfaStatusMessage", null);
		model.addAttribute("groupPage", null);
		model.addAttribute("groupSearchQuery", "");
		model.addAttribute("rolePage", null);
		model.addAttribute("roleSearchQuery", "");
		model.addAttribute("inheritedOnlyRoles", List.of());
		model.addAttribute("inheritedSourcesByRoleId", Map.of());
		model.addAttribute("groupsErrorMessage", null);
		model.addAttribute("groupsStatusMessage", null);
		model.addAttribute("rolesErrorMessage", null);
		model.addAttribute("rolesStatusMessage", null);
		model.addAttribute("activeSessions", List.of());
		model.addAttribute("sessionsStatusMessage", null);
		model.addAttribute("connectedAccounts", List.of());
		model.addAttribute("historyPage", null);
		model.addAttribute("rawJson", "{}");
		model.addAttribute("email", email);
		model.addAttribute("firstName", firstName);
		model.addAttribute("lastName", lastName);
		model.addAttribute("editErrorMessage", editErrorMessage);
		model.addAttribute("editStatusMessage", editStatusMessage);
		model.addAttribute("passwordErrorMessage", passwordErrorMessage);
		model.addAttribute("passwordStatusMessage", passwordStatusMessage);
		model.addAttribute("statusUpdateMessage", statusUpdateMessage);
		model.addAttribute("verificationStatusMessage", null);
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

	private static List<UUID> collectRequestedIds(List<UUID> ids, UUID singleId, int maxSize, String itemLabel) {
		LinkedHashSet<UUID> unique = new LinkedHashSet<>();
		if (ids != null) {
			for (UUID id : ids) {
				if (id != null) {
					unique.add(id);
				}
			}
		}
		if (singleId != null) {
			unique.add(singleId);
		}
		if (unique.isEmpty()) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "At least one " + itemLabel + " must be selected");
		}
		if (unique.size() > maxSize) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Cannot select more than " + maxSize + " " + itemLabel + "s at once");
		}
		return List.copyOf(unique);
	}

	private void populateRoleAttributes(
			Model model,
			Realm realm,
			User user,
			String roleQuery,
			int page,
			int size
	) {
		String trimmedQuery = roleQuery != null ? roleQuery.trim() : "";
		RolePage rolePage = this.roleService.findRolesPageByUser(realm.id(), user.id(), trimmedQuery, page, size);
		List<InheritedUserRole> inheritedRoles = this.groupService.findInheritedRolesByUser(realm.id(), user.id());
		Set<UUID> inheritedRoleIds = inheritedRoles.stream()
				.map(item -> item.role().id())
				.collect(Collectors.toSet());
		Set<UUID> directlyAssignedInheritedIds = this.roleService.findAssignedRoleIds(realm.id(), user.id(), inheritedRoleIds);
		Map<UUID, List<String>> inheritedSourcesByRoleId = inheritedRoles.stream()
				.collect(Collectors.toMap(item -> item.role().id(), InheritedUserRole::sourceGroupNames));
		List<InheritedUserRole> inheritedOnlyRoles = inheritedRoles.stream()
				.filter(item -> !directlyAssignedInheritedIds.contains(item.role().id()))
				.filter(item -> matchesRoleQuery(item.role(), trimmedQuery))
				.toList();
		model.addAttribute("rolePage", rolePage);
		model.addAttribute("roleSearchQuery", trimmedQuery);
		model.addAttribute("inheritedOnlyRoles", inheritedOnlyRoles);
		model.addAttribute("inheritedSourcesByRoleId", inheritedSourcesByRoleId);
	}

	private void populateGroupAttributes(
			Model model,
			Realm realm,
			User user,
			String groupQuery,
			int page,
			int size
	) {
		String trimmedQuery = groupQuery != null ? groupQuery.trim() : "";
		GroupPage groupPage = this.groupService.findGroupsPageByUser(realm.id(), user.id(), trimmedQuery, page, size);
		model.addAttribute("groupPage", groupPage);
		model.addAttribute("groupSearchQuery", trimmedQuery);
	}

	private static boolean matchesRoleQuery(Role role, String query) {
		if (query == null || query.isEmpty()) {
			return true;
		}
		String lowerQuery = query.toLowerCase(Locale.ROOT);
		if (role.name() != null && role.name().toLowerCase(Locale.ROOT).contains(lowerQuery)) {
			return true;
		}
		return role.description() != null && role.description().toLowerCase(Locale.ROOT).contains(lowerQuery);
	}

	private static String buildUserGroupsDetailUrl(String realmName, UUID userId, String groupQuery, int page, int size) {
		StringBuilder url = new StringBuilder("/admin/realms/")
				.append(realmName)
				.append("/users/")
				.append(userId)
				.append("?tab=groups");
		if (page > 0) {
			url.append("&groupPage=").append(page);
		}
		if (size > 0 && size != GroupService.DEFAULT_PAGE_SIZE) {
			url.append("&groupSize=").append(size);
		}
		if (groupQuery != null && !groupQuery.isEmpty()) {
			url.append("&groupQ=").append(URLEncoder.encode(groupQuery, StandardCharsets.UTF_8));
		}
		return url.toString();
	}

	private static String buildUserRolesDetailUrl(String realmName, UUID userId, String roleQuery, int page, int size) {
		StringBuilder url = new StringBuilder("/admin/realms/")
				.append(realmName)
				.append("/users/")
				.append(userId)
				.append("?tab=roles");
		if (page > 0) {
			url.append("&rolePage=").append(page);
		}
		if (size > 0 && size != RoleService.DEFAULT_PAGE_SIZE) {
			url.append("&roleSize=").append(size);
		}
		if (roleQuery != null && !roleQuery.isEmpty()) {
			url.append("&roleQ=").append(URLEncoder.encode(roleQuery, StandardCharsets.UTF_8));
		}
		return url.toString();
	}

	private static String emptyIfNull(String value) {
		return value != null ? value : "";
	}

	private static String normalizeTab(String tab) {
		if (tab == null || tab.isBlank()) {
			return "details";
		}
		String normalized = tab.trim().toLowerCase(Locale.ROOT);
		return VALID_DETAIL_TABS.contains(normalized) ? normalized : "details";
	}

	private List<AdminConnectedAccountView> loadConnectedAccounts(Realm realm, User user) {
		List<FederatedIdentity> links = this.federatedIdentityService.findAllByUser(realm.id(), user.id());
		if (links.isEmpty()) {
			return List.of();
		}
		Map<UUID, IdentityProvider> providersById = this.identityProviderService.findAllByRealm(realm.id()).stream()
				.collect(Collectors.toMap(IdentityProvider::id, p -> p));
		List<AdminConnectedAccountView> views = new ArrayList<>(links.size());
		for (FederatedIdentity link : links) {
			IdentityProvider provider = providersById.get(link.providerId());
			views.add(new AdminConnectedAccountView(
					provider != null ? provider.displayName() : link.providerId().toString(),
					provider != null ? provider.providerType().name() : "UNKNOWN",
					provider != null ? provider.alias() : "unknown",
					provider != null ? provider.providerType().iconName() : "link-2",
					link.externalUserId(),
					link.externalEmail(),
					link.createdAt()
			));
		}
		return views;
	}

	private static String buildRawUserJson(
			Realm realm,
			User user,
			boolean hasPassword,
			boolean mfaEnabled,
			List<String> effectiveRoleNames,
			List<String> assignedGroupNames,
			List<AdminConnectedAccountView> connectedAccounts
	) {
		StringBuilder sb = new StringBuilder(512);
		sb.append("{\n");
		appendJsonField(sb, "id", user.id().toString(), true);
		appendJsonField(sb, "realm", realm.name(), true);
		appendJsonField(sb, "realm_id", user.realmId().toString(), true);
		appendJsonField(sb, "username", user.username(), true);
		appendJsonField(sb, "email", user.email(), true);
		sb.append("  \"email_verified\": ").append(user.emailVerified()).append(",\n");
		appendJsonField(sb, "first_name", user.firstName(), true);
		appendJsonField(sb, "last_name", user.lastName(), true);
		sb.append("  \"enabled\": ").append(user.enabled()).append(",\n");
		sb.append("  \"has_password\": ").append(hasPassword).append(",\n");
		sb.append("  \"mfa_enabled\": ").append(mfaEnabled).append(",\n");
		sb.append("  \"failed_login_attempts\": ").append(user.failedLoginAttempts()).append(",\n");
		appendJsonField(sb, "locked_until", user.lockedUntil() != null ? user.lockedUntil().toString() : null, true);
		sb.append("  \"roles\": [");
		if (effectiveRoleNames != null && !effectiveRoleNames.isEmpty()) {
			sb.append('\n');
			for (int i = 0; i < effectiveRoleNames.size(); i++) {
				sb.append("    ").append(jsonString(effectiveRoleNames.get(i)));
				if (i + 1 < effectiveRoleNames.size()) {
					sb.append(',');
				}
				sb.append('\n');
			}
			sb.append("  ");
		}
		sb.append("],\n");
		sb.append("  \"groups\": [");
		if (assignedGroupNames != null && !assignedGroupNames.isEmpty()) {
			sb.append('\n');
			for (int i = 0; i < assignedGroupNames.size(); i++) {
				sb.append("    ").append(jsonString(assignedGroupNames.get(i)));
				if (i + 1 < assignedGroupNames.size()) {
					sb.append(',');
				}
				sb.append('\n');
			}
			sb.append("  ");
		}
		sb.append("],\n");
		sb.append("  \"identities\": [");
		if (connectedAccounts != null && !connectedAccounts.isEmpty()) {
			sb.append('\n');
			for (int i = 0; i < connectedAccounts.size(); i++) {
				AdminConnectedAccountView account = connectedAccounts.get(i);
				sb.append("    {\n");
				sb.append("      \"provider\": ").append(jsonString(account.providerType())).append(",\n");
				sb.append("      \"connection\": ").append(jsonString(account.providerAlias())).append(",\n");
				sb.append("      \"user_id\": ").append(jsonString(account.externalUserId())).append(",\n");
				sb.append("      \"email\": ").append(jsonString(account.externalEmail())).append(",\n");
				sb.append("      \"linked_at\": ").append(jsonString(account.createdAt() != null ? account.createdAt().toString() : null)).append('\n');
				sb.append("    }");
				if (i + 1 < connectedAccounts.size()) {
					sb.append(',');
				}
				sb.append('\n');
			}
			sb.append("  ");
		}
		sb.append("],\n");
		appendJsonField(sb, "created_at", user.createdAt().toString(), true);
		appendJsonField(sb, "updated_at", user.updatedAt().toString(), false);
		sb.append('}');
		return sb.toString();
	}

	private static void appendJsonField(StringBuilder sb, String key, String value, boolean comma) {
		sb.append("  \"").append(key).append("\": ").append(jsonString(value));
		if (comma) {
			sb.append(',');
		}
		sb.append('\n');
	}

	private static String jsonString(String value) {
		if (value == null) {
			return "null";
		}
		StringBuilder escaped = new StringBuilder(value.length() + 2);
		escaped.append('"');
		for (int i = 0; i < value.length(); i++) {
			char ch = value.charAt(i);
			switch (ch) {
				case '"' -> escaped.append("\\\"");
				case '\\' -> escaped.append("\\\\");
				case '\b' -> escaped.append("\\b");
				case '\f' -> escaped.append("\\f");
				case '\n' -> escaped.append("\\n");
				case '\r' -> escaped.append("\\r");
				case '\t' -> escaped.append("\\t");
				default -> {
					if (ch < 0x20) {
						escaped.append(String.format(Locale.ROOT, "\\u%04x", (int) ch));
					}
					else {
						escaped.append(ch);
					}
				}
			}
		}
		escaped.append('"');
		return escaped.toString();
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
