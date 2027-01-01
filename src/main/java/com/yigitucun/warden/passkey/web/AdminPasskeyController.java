package com.yigitucun.warden.passkey.web;

import java.util.UUID;

import com.yigitucun.warden.passkey.application.PasskeyWebDtos;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.passkey.application.PasskeyNotFoundException;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.realm.application.RealmNotFoundException;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserNotFoundException;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/admin/realms/{realm}/users/{userId}/passkeys")
public class AdminPasskeyController {

	private final RealmService realmService;
	private final UserService userService;
	private final PasskeyService passkeyService;
	private final AuditLogService auditLogService;

	public AdminPasskeyController(
			RealmService realmService,
			UserService userService,
			PasskeyService passkeyService,
			AuditLogService auditLogService
	) {
		this.realmService = realmService;
		this.userService = userService;
		this.passkeyService = passkeyService;
		this.auditLogService = auditLogService;
	}

	@DeleteMapping(value = "/{id}", produces = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<?> deletePasskey(
			@PathVariable("realm") String realmName,
			@PathVariable("userId") UUID userId,
			@PathVariable("id") UUID passkeyId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm;
		User user;
		try {
			realm = this.realmService.getByName(realmName);
			user = this.userService.getById(realm.id(), userId);
			this.passkeyService.removePasskeyByAdmin(realm.id(), user.id(), passkeyId);
		}
		catch (RealmNotFoundException | UserNotFoundException | PasskeyNotFoundException ex) {
			return ResponseEntity.status(HttpStatus.NOT_FOUND)
					.contentType(MediaType.APPLICATION_JSON)
					.body(new PasskeyWebDtos.PasskeyErrorResponse(
							HttpStatus.NOT_FOUND.value(),
							HttpStatus.NOT_FOUND.getReasonPhrase(),
							ex.getMessage()
					));
		}

		this.auditLogService.recordForActor(
				realm.id(),
				authentication,
				AuditAction.PASSKEY_REMOVED_BY_ADMIN,
				"PASSKEY",
				passkeyId.toString(),
				request,
				user.username()
		);
		return ResponseEntity.noContent().build();
	}

}
