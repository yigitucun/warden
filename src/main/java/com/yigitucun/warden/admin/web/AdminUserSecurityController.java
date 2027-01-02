package com.yigitucun.warden.admin.web;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.credential.application.PasswordPolicyViolationException;
import com.yigitucun.warden.idp.application.FederatedIdentityNotFoundException;
import com.yigitucun.warden.idp.application.FederatedIdentityService;
import com.yigitucun.warden.idp.application.FederatedIdentityService.AdminUnlinkResult;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.FederatedIdentity;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.session.application.UserSessionNotFoundException;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.session.domain.UserSession;
import com.yigitucun.warden.user.application.UserNotFoundException;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.userlifecycle.application.UserLifecycleService;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
@RequestMapping("/admin/realms/{realm}/users")
class AdminUserSecurityController {

	private final CredentialService credentialService;
	private final UserSessionService userSessionService;
	private final UserLifecycleService userLifecycleService;
	private final TotpMfaService totpMfaService;
	private final EmailMfaService emailMfaService;
	private final TrustedDeviceService trustedDeviceService;
	private final FederatedIdentityService federatedIdentityService;
	private final IdentityProviderService identityProviderService;
	private final AuditLogService auditLogService;
	private final AdminUserViewSupport support;
	private final WardenLocalizer localizer;

	AdminUserSecurityController(
			CredentialService credentialService,
			UserSessionService userSessionService,
			UserLifecycleService userLifecycleService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			TrustedDeviceService trustedDeviceService,
			FederatedIdentityService federatedIdentityService,
			IdentityProviderService identityProviderService,
			AuditLogService auditLogService,
			AdminUserViewSupport support,
			WardenLocalizer localizer
	) {
		this.credentialService = credentialService;
		this.userSessionService = userSessionService;
		this.userLifecycleService = userLifecycleService;
		this.totpMfaService = totpMfaService;
		this.emailMfaService = emailMfaService;
		this.trustedDeviceService = trustedDeviceService;
		this.federatedIdentityService = federatedIdentityService;
		this.identityProviderService = identityProviderService;
		this.auditLogService = auditLogService;
		this.support = support;
		this.localizer = localizer;
	}

	@PostMapping("/{id}/sessions/{sessionId}/revoke")
	public String revokeUserSession(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@PathVariable("sessionId") UUID sessionId,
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
			UserSession revoked = this.userSessionService.revokeUserSession(realm.id(), existing.id(), sessionId);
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
			if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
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
			@RequestHeader(name = AdminUserViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		User existing = this.support.getUserOrNotFound(realm, userId);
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
		if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
			AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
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
			@RequestHeader(name = AdminUserViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		User existing = this.support.getUserOrNotFound(realm, userId);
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
		if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
			AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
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
			@RequestHeader(name = AdminUserViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		User existing = this.support.getUserOrNotFound(realm, userId);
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
		if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
			AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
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

	@PostMapping("/{id}/identities/{identityId}/unlink")
	public String unlinkFederatedIdentity(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@PathVariable("identityId") UUID identityId,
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
			AdminUnlinkResult result = this.federatedIdentityService.unlinkIdentityByAdmin(
					realm.id(), existing.id(), identityId);
			FederatedIdentity unlinked = result.unlinkedIdentity();
			IdentityProvider provider = this.identityProviderService.findById(realm.id(), unlinked.providerId())
					.orElse(null);
			String providerAlias = provider != null ? provider.alias() : unlinked.providerId().toString();
			String providerDisplayName = provider != null ? provider.displayName() : providerAlias;
			String details = "provider=" + providerAlias
					+ ", providerId=" + unlinked.providerId()
					+ ", targetUserId=" + existing.id()
					+ (result.removedLastAuthMethod() ? ", removedLastAuthMethod=true" : "");
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.FEDERATED_IDENTITY_UNLINKED,
					"USER",
					existing.id().toString(),
					request,
					details
			);
			String statusMessage = this.localizer.text(
					result.removedLastAuthMethod()
							? "admin.users.connectedAccounts.status.unlinkedLastAuth"
							: "admin.users.connectedAccounts.status.unlinked",
					providerDisplayName
			);
			if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", existing);
				model.addAttribute("connectedAccounts", this.support.loadConnectedAccounts(realm, existing));
				model.addAttribute("connectedAccountsStatusMessage", statusMessage);
				return "pages/admin/users/connectedAccountsSection";
			}
			redirectAttributes.addFlashAttribute("connectedAccountsStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/users/" + existing.id() + "?tab=connected-accounts";
		}
		catch (FederatedIdentityNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Linked identity not found: " + identityId, ex);
		}
	}

	@PostMapping("/{id}/mfa/reset")
	public String resetMfa(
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
		this.totpMfaService.disableMfa(realm.id(), existing.id());
		User updated = this.emailMfaService.resetForUserByAdmin(realm.id(), existing.id());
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
		if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
			AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
			model.addAttribute("layout", layout);
			model.addAttribute("realm", realm);
			model.addAttribute("user", updated);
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

		String validationError = this.support.validatePasswordInput(realm, password, confirmPassword);
		if (validationError != null) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			return renderPasswordError(realm, existing, validationError, hxRequest, authentication, csrfToken, model);
		}

		try {
			// Admin reset allows override when needed for recovery, while CredentialService still archives history
			// and UserLifecycleService atomically revokes active sessions, OAuth2 tokens, and trusted devices.
			this.userLifecycleService.resetPasswordByAdmin(
					realm.id(),
					existing.id(),
					password,
					() -> this.auditLogService.recordForActor(
							realm.id(), authentication, AuditAction.USER_PASSWORD_RESET, "USER",
							existing.id().toString(), request, existing.username())
			);
			String statusMessage = this.localizer.text("admin.users.status.passwordUpdated");
			if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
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
			String errorMessage = this.support.resolvePasswordPolicyError(ex);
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

	private String renderPasswordError(
			Realm realm,
			User user,
			String errorMessage,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
		boolean hasPassword = this.credentialService.hasPassword(realm.id(), user.id());
		if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
			model.addAttribute("layout", layout);
			model.addAttribute("realm", realm);
			model.addAttribute("user", user);
			model.addAttribute("hasPassword", hasPassword);
			model.addAttribute("passwordErrorMessage", errorMessage);
			model.addAttribute("passwordStatusMessage", null);
			return "pages/admin/users/passwordSection";
		}
		this.support.populateDetailModel(model, layout, realm, user, "security", hasPassword,
				AdminUserViewSupport.emptyIfNull(user.email()),
				AdminUserViewSupport.emptyIfNull(user.firstName()),
				AdminUserViewSupport.emptyIfNull(user.lastName()),
				null, null, errorMessage, null, null, null);
		return "pages/admin/users/detail";
	}

}
