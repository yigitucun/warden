package com.yigitucun.warden.api.web;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.api.web.dto.UserApiDtos.UserSessionResponse;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.session.domain.UserSession;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(path = "/api/v1/realms/{realm}/users/{userId}/sessions", produces = MediaType.APPLICATION_JSON_VALUE)
public class UserSessionApiController {

	private final RealmService realmService;
	private final UserService userService;
	private final UserSessionService userSessionService;
	private final TrustedDeviceService trustedDeviceService;
	private final AdminApiAuditHelper auditHelper;

	public UserSessionApiController(
			RealmService realmService,
			UserService userService,
			UserSessionService userSessionService,
			TrustedDeviceService trustedDeviceService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.userService = userService;
		this.userSessionService = userSessionService;
		this.trustedDeviceService = trustedDeviceService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public List<UserSessionResponse> list(
			@PathVariable("realm") String realmSlug,
			@PathVariable("userId") UUID userId
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		User user = this.userService.getById(realm.id(), userId);
		return this.userSessionService.findActiveByUser(realm.id(), user.id()).stream()
				.map(UserSessionResponse::from)
				.toList();
	}

	@DeleteMapping("/{sessionId}")
	public ResponseEntity<Void> revokeOne(
			@PathVariable("realm") String realmSlug,
			@PathVariable("userId") UUID userId,
			@PathVariable("sessionId") UUID sessionId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		User user = this.userService.getById(realm.id(), userId);
		UserSession revoked = this.userSessionService.revokeUserSession(realm.id(), user.id(), sessionId);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.SESSION_REVOKED,
				"SESSION",
				revoked.id().toString(),
				request,
				user.username()
		);
		return ResponseEntity.noContent().build();
	}

	@DeleteMapping
	public ResponseEntity<Void> revokeAll(
			@PathVariable("realm") String realmSlug,
			@PathVariable("userId") UUID userId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		User user = this.userService.getById(realm.id(), userId);
		this.userSessionService.revokeAllUserSessions(realm.id(), user.id());
		this.trustedDeviceService.revokeAllDevices(realm.id(), user.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.USER_SESSIONS_REVOKED,
				"USER",
				user.id().toString(),
				request,
				user.username()
		);
		return ResponseEntity.noContent().build();
	}

}
