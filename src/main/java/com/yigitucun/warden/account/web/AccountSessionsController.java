package com.yigitucun.warden.account.web;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.session.application.UserSessionNotFoundException;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.session.domain.UserSession;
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
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import static com.yigitucun.warden.account.web.AccountWebSupport.HX_REQUEST_HEADER;
import static com.yigitucun.warden.account.web.AccountWebSupport.isHtmxRequest;

@Controller
@RequestMapping("/realms/{realm}/account")
public class AccountSessionsController {

	private final AccountWebSupport support;
	private final UserSessionService userSessionService;
	private final TrustedDeviceService trustedDeviceService;
	private final AuditLogService auditLogService;
	private final WardenLocalizer localizer;

	public AccountSessionsController(
			AccountWebSupport support,
			UserSessionService userSessionService,
			TrustedDeviceService trustedDeviceService,
			AuditLogService auditLogService,
			WardenLocalizer localizer
	) {
		this.support = support;
		this.userSessionService = userSessionService;
		this.trustedDeviceService = trustedDeviceService;
		this.auditLogService = auditLogService;
		this.localizer = localizer;
	}

	@GetMapping("/sessions")
	public String sessions(
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			Model model
	) {
		Realm realm = RealmContext.current();
		User user = this.support.requireUserInRealm(authentication, realm);
		HttpSession httpSession = request.getSession(false);

		this.support.populateCommon(model, realm, user, "sessions", csrfToken);
		model.addAttribute("activeSessions", this.userSessionService.findActiveByUser(realm.id(), user.id()));
		model.addAttribute("currentSessionId", httpSession != null ? httpSession.getId() : "");
		model.addAttribute("trustedDevices", this.trustedDeviceService.listActiveDevices(realm.id(), user.id()));
		if (!model.containsAttribute("sessionsStatusMessage")) {
			model.addAttribute("sessionsStatusMessage", null);
		}
		if (!model.containsAttribute("trustedDevicesStatusMessage")) {
			model.addAttribute("trustedDevicesStatusMessage", null);
		}
		return "pages/account/sessions";
	}

	@PostMapping("/trusted-devices/{deviceId}/revoke")
	public String revokeTrustedDevice(
			@PathVariable("deviceId") UUID deviceId,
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

		boolean revoked = this.trustedDeviceService.revokeDevice(realm.id(), user.id(), deviceId);
		if (!revoked) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Trusted device not found: " + deviceId);
		}
		this.auditLogService.record(
				realm.id(),
				user.id(),
				user.username(),
				AuditAction.TRUSTED_DEVICE_REVOKED,
				"TRUSTED_DEVICE",
				deviceId.toString(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				user.username()
		);
		String statusMessage = this.localizer.text("account.trustedDevices.status.revokedOne");
		if (isHtmxRequest(hxRequest)) {
			this.support.populateCommon(model, realm, user, "sessions", csrfToken);
			model.addAttribute("trustedDevices", this.trustedDeviceService.listActiveDevices(realm.id(), user.id()));
			model.addAttribute("trustedDevicesStatusMessage", statusMessage);
			return "pages/account/trustedDevicesSection";
		}
		redirectAttributes.addFlashAttribute("trustedDevicesStatusMessage", statusMessage);
		return "redirect:/realms/" + realm.name() + "/account?tab=sessions";
	}

	@PostMapping("/trusted-devices/revoke-all")
	public String revokeAllTrustedDevices(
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

		int count = this.trustedDeviceService.revokeAllDevices(realm.id(), user.id());
		this.trustedDeviceService.clearCookie(realm, request, response);
		this.auditLogService.record(
				realm.id(),
				user.id(),
				user.username(),
				AuditAction.TRUSTED_DEVICES_REVOKED,
				"USER",
				user.id().toString(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				"count=" + count
		);
		String statusMessage = this.localizer.text("account.trustedDevices.status.revokedAll");
		if (isHtmxRequest(hxRequest)) {
			this.support.populateCommon(model, realm, user, "sessions", csrfToken);
			model.addAttribute("trustedDevices", List.of());
			model.addAttribute("trustedDevicesStatusMessage", statusMessage);
			return "pages/account/trustedDevicesSection";
		}
		redirectAttributes.addFlashAttribute("trustedDevicesStatusMessage", statusMessage);
		return "redirect:/realms/" + realm.name() + "/account?tab=sessions";
	}

	@PostMapping("/sessions/{sessionId}/revoke")
	public String revokeSession(
			@PathVariable("sessionId") UUID sessionId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = RealmContext.current();
		User user = this.support.requireUserInRealm(authentication, realm);

		List<UserSession> ownActive = this.userSessionService.findActiveByUser(realm.id(), user.id());
		boolean ownedByUser = ownActive.stream().anyMatch(s -> s.id().equals(sessionId));
		if (!ownedByUser) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Session not found: " + sessionId);
		}

		try {
			UserSession revoked = this.userSessionService.revokeSession(realm.id(), sessionId);
			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.SESSION_REVOKED,
					"SESSION",
					revoked.id().toString(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					user.username()
			);
			String statusMessage = this.localizer.text("account.sessions.status.revokedOne");
			if (isHtmxRequest(hxRequest)) {
				HttpSession httpSession = request.getSession(false);
				this.support.populateCommon(model, realm, user, "sessions", csrfToken);
				model.addAttribute("activeSessions", this.userSessionService.findActiveByUser(realm.id(), user.id()));
				model.addAttribute("currentSessionId", httpSession != null ? httpSession.getId() : "");
				model.addAttribute("sessionsStatusMessage", statusMessage);
				return "pages/account/sessionsSection";
			}
			redirectAttributes.addFlashAttribute("sessionsStatusMessage", statusMessage);
			return "redirect:/realms/" + realm.name() + "/account/sessions";
		}
		catch (UserSessionNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Session not found: " + sessionId, ex);
		}
	}

	@PostMapping("/sessions/revoke-others")
	public String revokeOtherSessions(
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = RealmContext.current();
		User user = this.support.requireUserInRealm(authentication, realm);
		HttpSession httpSession = request.getSession(false);
		String currentSessionId = httpSession != null ? httpSession.getId() : null;

		this.userSessionService.revokeOtherUserSessions(realm.id(), user.id(), currentSessionId);
		this.auditLogService.record(
				realm.id(),
				user.id(),
				user.username(),
				AuditAction.USER_SESSIONS_REVOKED,
				"USER",
				user.id().toString(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				"other-sessions"
		);

		String statusMessage = this.localizer.text("account.sessions.status.revokedOthers");
		if (isHtmxRequest(hxRequest)) {
			this.support.populateCommon(model, realm, user, "sessions", csrfToken);
			model.addAttribute("activeSessions", this.userSessionService.findActiveByUser(realm.id(), user.id()));
			model.addAttribute("currentSessionId", currentSessionId != null ? currentSessionId : "");
			model.addAttribute("sessionsStatusMessage", statusMessage);
			return "pages/account/sessionsSection";
		}
		redirectAttributes.addFlashAttribute("sessionsStatusMessage", statusMessage);
		return "redirect:/realms/" + realm.name() + "/account/sessions";
	}

}
