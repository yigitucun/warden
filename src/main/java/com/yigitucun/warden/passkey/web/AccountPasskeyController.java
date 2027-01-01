package com.yigitucun.warden.passkey.web;

import java.util.UUID;

import com.yigitucun.warden.passkey.application.PasskeyWebDtos;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.passkey.application.PasskeyAccountPrincipalResolver;
import com.yigitucun.warden.passkey.application.PasskeyAccountPrincipalResolver.AuthenticatedAccountPrincipal;
import com.yigitucun.warden.passkey.application.PasskeyException;
import com.yigitucun.warden.passkey.application.PasskeyNotFoundException;
import com.yigitucun.warden.passkey.application.PasskeyRegistrationStart;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.passkey.application.PasskeyVerificationException;
import com.yigitucun.warden.passkey.domain.PendingPasskeyChallenge;
import com.yigitucun.warden.passkey.domain.UserPasskey;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserNotFoundException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@RestController
@RequestMapping("/realms/{realm}/account/passkeys")
public class AccountPasskeyController {

	private final PasskeyService passkeyService;
	private final AuditLogService auditLogService;
	private final PasskeyAccountPrincipalResolver principalResolver;
	private final JsonMapper jsonMapper;

	public AccountPasskeyController(
			PasskeyService passkeyService,
			AuditLogService auditLogService,
			PasskeyAccountPrincipalResolver principalResolver,
			JsonMapper jsonMapper
	) {
		this.passkeyService = passkeyService;
		this.auditLogService = auditLogService;
		this.principalResolver = principalResolver;
		this.jsonMapper = jsonMapper;
	}

	@PostMapping(value = "/options", produces = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<?> registrationOptions(Authentication authentication, HttpServletRequest request) {
		Realm realm = RealmContext.current();
		AuthenticatedAccountPrincipal principal = requireAuthenticatedPrincipal(realm, authentication, request);
		if (!realm.enabled() || !realm.passkeysEnabled()) {
			return error(HttpStatus.FORBIDDEN, "Passkeys are disabled for this realm");
		}

		try {
			PasskeyRegistrationStart start = this.passkeyService.beginRegistration(realm, principal.userId());
			HttpSession session = request.getSession(true);
			session.setAttribute(PendingPasskeyChallenge.REGISTRATION_SESSION_ATTRIBUTE, start.pendingChallenge());
			return ResponseEntity.ok()
					.contentType(MediaType.APPLICATION_JSON)
					.body(start.optionsJson());
		}
		catch (UserNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		catch (PasskeyException ex) {
			return error(HttpStatus.CONFLICT, ex.getMessage());
		}
	}

	@PostMapping(produces = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<?> completeRegistration(
			@RequestBody(required = false) String rawBody,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = RealmContext.current();
		AuthenticatedAccountPrincipal principal = requireAuthenticatedPrincipal(realm, authentication, request);

		// Consume pending challenge immediately before verification
		PendingPasskeyChallenge pendingChallenge = consumeRegistrationChallenge(request);

		if (!realm.enabled() || !realm.passkeysEnabled()) {
			return error(HttpStatus.FORBIDDEN, "Passkeys are disabled for this realm");
		}

		ExtractedRegistrationPayload payload = extractRegistrationPayload(rawBody);
		if (payload == null || payload.credentialJson() == null || payload.credentialJson().isBlank()) {
			return error(HttpStatus.BAD_REQUEST, "Passkey registration payload is required");
		}

		try {
			UserPasskey saved = this.passkeyService.completeRegistration(
					realm,
					principal.userId(),
					pendingChallenge,
					payload.credentialJson(),
					payload.label()
			);
			this.auditLogService.record(
					realm.id(),
					principal.userId(),
					principal.username(),
					AuditAction.PASSKEY_REGISTERED,
					"PASSKEY",
					saved.id().toString(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					saved.label()
			);
			return ResponseEntity.status(HttpStatus.CREATED)
					.contentType(MediaType.APPLICATION_JSON)
					.body(PasskeyWebDtos.PasskeySummaryResponse.from(saved));
		}
		catch (UserNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		catch (PasskeyVerificationException | IllegalArgumentException ex) {
			return error(HttpStatus.BAD_REQUEST, ex.getMessage());
		}
		catch (PasskeyException ex) {
			return error(HttpStatus.CONFLICT, ex.getMessage());
		}
	}

	@PatchMapping(value = "/{id}", produces = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<?> renamePasskey(
			@PathVariable("id") UUID passkeyId,
			@RequestBody(required = false) PasskeyWebDtos.PasskeyRenameRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = RealmContext.current();
		AuthenticatedAccountPrincipal principal = requireAuthenticatedPrincipal(realm, authentication, request);
		String label = body != null ? body.label() : null;
		try {
			UserPasskey updated = this.passkeyService.renamePasskey(realm.id(), principal.userId(), passkeyId, label);
			return ResponseEntity.ok(PasskeyWebDtos.PasskeySummaryResponse.from(updated));
		}
		catch (PasskeyNotFoundException ex) {
			return error(HttpStatus.NOT_FOUND, ex.getMessage());
		}
		catch (IllegalArgumentException ex) {
			return error(HttpStatus.BAD_REQUEST, ex.getMessage());
		}
	}

	@DeleteMapping(value = "/{id}", produces = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<?> deletePasskey(
			@PathVariable("id") UUID passkeyId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = RealmContext.current();
		AuthenticatedAccountPrincipal principal = requireAuthenticatedPrincipal(realm, authentication, request);
		try {
			this.passkeyService.removePasskey(realm, principal.userId(), passkeyId);
			this.auditLogService.record(
					realm.id(),
					principal.userId(),
					principal.username(),
					AuditAction.PASSKEY_REMOVED,
					"PASSKEY",
					passkeyId.toString(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					null
			);
			return ResponseEntity.noContent().build();
		}
		catch (PasskeyNotFoundException ex) {
			return error(HttpStatus.NOT_FOUND, ex.getMessage());
		}
		catch (IllegalStateException ex) {
			return error(HttpStatus.CONFLICT, ex.getMessage());
		}
	}

	private AuthenticatedAccountPrincipal requireAuthenticatedPrincipal(
			Realm realm,
			Authentication authentication,
			HttpServletRequest request
	) {
		AuthenticatedAccountPrincipal principal = this.principalResolver.resolve(authentication)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authentication required"));
		if (this.principalResolver.hasPendingMfa(request)) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "MFA verification is still pending");
		}
		if (!realm.id().equals(principal.realmId())) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Cross-realm access denied");
		}
		return principal;
	}

	private PendingPasskeyChallenge consumeRegistrationChallenge(HttpServletRequest request) {
		HttpSession session = request.getSession(false);
		if (session == null) {
			return null;
		}
		Object attr = session.getAttribute(PendingPasskeyChallenge.REGISTRATION_SESSION_ATTRIBUTE);
		session.removeAttribute(PendingPasskeyChallenge.REGISTRATION_SESSION_ATTRIBUTE);
		return attr instanceof PendingPasskeyChallenge challenge ? challenge : null;
	}

	private ExtractedRegistrationPayload extractRegistrationPayload(String rawBody) {
		if (rawBody == null || rawBody.isBlank()) {
			return null;
		}
		try {
			JsonNode root = this.jsonMapper.readTree(rawBody);
			if (root == null || !root.isObject()) {
				return null;
			}
			String label = root.hasNonNull("label") ? root.get("label").asString() : null;
			if (root.has("credential")) {
				JsonNode credNode = root.get("credential");
				if (credNode == null || credNode.isNull()) {
					return null;
				}
				String credJson = credNode.isString()
						? credNode.asString()
						: this.jsonMapper.writeValueAsString(credNode);
				return new ExtractedRegistrationPayload(credJson, label);
			}
			return new ExtractedRegistrationPayload(rawBody, label);
		}
		catch (RuntimeException ex) {
			return null;
		}
	}

	private static ResponseEntity<PasskeyWebDtos.PasskeyErrorResponse> error(HttpStatus status, String message) {
		return ResponseEntity.status(status)
				.contentType(MediaType.APPLICATION_JSON)
				.body(new PasskeyWebDtos.PasskeyErrorResponse(status.value(), status.getReasonPhrase(), message));
	}

	private record ExtractedRegistrationPayload(String credentialJson, String label) {
	}

}
