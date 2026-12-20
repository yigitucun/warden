package com.yigitucun.warden.admin.web;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.session.application.UserSessionNotFoundException;
import com.yigitucun.warden.session.application.UserSessionPage;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.session.domain.UserSession;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.HttpServletRequest;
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
@RequestMapping("/admin/realms/{realm}/sessions")
public class AdminSessionController {

	private static final String HX_REQUEST_HEADER = "HX-Request";

	private final RealmService realmService;
	private final UserService userService;
	private final UserSessionService userSessionService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminSessionController(
			RealmService realmService,
			UserService userService,
			UserSessionService userSessionService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.userService = userService;
		this.userSessionService = userSessionService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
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
		AdminLayoutModel layout = this.layoutSupport.createLayout("sessions", realm.name(), authentication, csrfToken);
		String trimmedQuery = query.trim();
		UserSessionPage sessionPage = this.userSessionService.findActivePageByRealm(realm.id(), trimmedQuery, page, size);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("sessionPage", sessionPage);
		model.addAttribute("sessions", toSessionViews(realm, sessionPage.items()));
		model.addAttribute("searchQuery", trimmedQuery);
		if (!model.containsAttribute("statusMessage")) {
			model.addAttribute("statusMessage", null);
		}
		return "pages/admin/sessions/list";
	}

	@PostMapping("/{sessionId}/revoke")
	public String revokeViaPost(
			@PathVariable("realm") String realmName,
			@PathVariable("sessionId") UUID sessionId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRevoke(realmName, sessionId, hxRequest, authentication, csrfToken, request, redirectAttributes, model);
	}

	@DeleteMapping("/{sessionId}")
	public String revoke(
			@PathVariable("realm") String realmName,
			@PathVariable("sessionId") UUID sessionId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRevoke(realmName, sessionId, hxRequest, authentication, csrfToken, request, redirectAttributes, model);
	}

	private String performRevoke(
			String realmName,
			UUID sessionId,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		try {
			UserSession revoked = this.userSessionService.revokeSession(realm.id(), sessionId);
			String username = this.userService.findById(realm.id(), revoked.userId())
					.map(User::username)
					.orElse(revoked.userId().toString());
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.SESSION_REVOKED,
					"SESSION",
					revoked.id().toString(),
					request,
					username
			);
			String statusMessage = this.localizer.text("admin.sessions.status.revoked");
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("sessions", realm.name(), authentication, csrfToken);
				UserSessionPage sessionPage = this.userSessionService.findActivePageByRealm(realm.id(), "", 0, UserSessionService.DEFAULT_PAGE_SIZE);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("sessionPage", sessionPage);
				model.addAttribute("sessions", toSessionViews(realm, sessionPage.items()));
				model.addAttribute("searchQuery", "");
				model.addAttribute("statusMessage", statusMessage);
				return "pages/admin/sessions/sessionsSection";
			}
			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/sessions";
		}
		catch (UserSessionNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Session not found: " + sessionId, ex);
		}
	}

	private List<AdminSessionView> toSessionViews(Realm realm, List<UserSession> activeSessions) {
		if (activeSessions.isEmpty()) {
			return List.of();
		}
		List<UUID> userIds = activeSessions.stream()
				.map(UserSession::userId)
				.distinct()
				.toList();
		Map<UUID, String> usernames = this.userService.findByIds(realm.id(), userIds).stream()
				.collect(Collectors.toMap(User::id, User::username));
		return activeSessions.stream()
				.map(session -> new AdminSessionView(
						session.id(),
						session.userId(),
						usernames.getOrDefault(session.userId(), session.userId().toString()),
						session.ipAddress(),
						session.userAgent(),
						session.createdAt(),
						session.lastAccessedAt()
				))
				.toList();
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
