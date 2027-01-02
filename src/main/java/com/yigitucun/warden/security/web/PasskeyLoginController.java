package com.yigitucun.warden.security.web;

import java.util.Base64;

import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.application.ClientKeyResolver;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.EffectiveClientConnections;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService.ResolvedOrganizationAuthContext;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.passkey.application.PasskeyAuthenticationResult;
import com.yigitucun.warden.passkey.application.PasskeyAuthenticationStart;
import com.yigitucun.warden.passkey.application.PasskeyException;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.passkey.domain.PendingPasskeyChallenge;
import com.yigitucun.warden.passkey.application.PasskeyWebDtos;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.application.LoginCompletionResult;
import com.yigitucun.warden.security.application.LoginCompletionService;
import com.yigitucun.warden.web.SafeRedirectValidator;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@RestController
@RequestMapping("/realms/{realm}/login/passkey")
public class PasskeyLoginController {

	private final PasskeyService passkeyService;
	private final UserService userService;
	private final LoginCompletionService loginCompletionService;
	private final AuditLogService auditLogService;
	private final SecurityEventRecorder securityEventRecorder;
	private final OAuth2ClientService oauth2ClientService;
	private final ClientConnectionService clientConnectionService;
	private final @Nullable OrganizationAuthContextService organizationAuthContextService;
	private final @Nullable OrganizationLookup organizationLookup;
	private final @Nullable AttackProtectionSettingsService attackProtectionSettingsService;
	private final JsonMapper jsonMapper;

	public PasskeyLoginController(
			PasskeyService passkeyService,
			UserService userService,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			ClientConnectionService clientConnectionService,
			JsonMapper jsonMapper
	) {
		this(
				passkeyService,
				userService,
				loginCompletionService,
				auditLogService,
				securityEventRecorder,
				oauth2ClientService,
				clientConnectionService,
				jsonMapper,
				null,
				null,
				null
		);
	}

	public PasskeyLoginController(
			PasskeyService passkeyService,
			UserService userService,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			ClientConnectionService clientConnectionService,
			JsonMapper jsonMapper,
			@Nullable OrganizationAuthContextService organizationAuthContextService,
			@Nullable OrganizationLookup organizationLookup
	) {
		this(
				passkeyService,
				userService,
				loginCompletionService,
				auditLogService,
				securityEventRecorder,
				oauth2ClientService,
				clientConnectionService,
				jsonMapper,
				organizationAuthContextService,
				organizationLookup,
				null
		);
	}

	@Autowired
	public PasskeyLoginController(
			PasskeyService passkeyService,
			UserService userService,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			ClientConnectionService clientConnectionService,
			JsonMapper jsonMapper,
			@Nullable OrganizationAuthContextService organizationAuthContextService,
			@Nullable OrganizationLookup organizationLookup,
			@Nullable AttackProtectionSettingsService attackProtectionSettingsService
	) {
		this.passkeyService = passkeyService;
		this.userService = userService;
		this.loginCompletionService = loginCompletionService;
		this.auditLogService = auditLogService;
		this.securityEventRecorder = securityEventRecorder;
		this.oauth2ClientService = oauth2ClientService;
		this.clientConnectionService = clientConnectionService;
		this.organizationAuthContextService = organizationAuthContextService;
		this.organizationLookup = organizationLookup;
		this.attackProtectionSettingsService = attackProtectionSettingsService;
		this.jsonMapper = jsonMapper;
	}

	@PostMapping(value = "/options", produces = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<?> options(
			@RequestBody(required = false) PasskeyWebDtos.PasskeyLoginOptionsRequest body,
			HttpServletRequest request
	) {
		Realm realm = RealmContext.current();
		if (!realm.enabled() || !realm.passkeysEnabled()) {
			return error(HttpStatus.FORBIDDEN, "Passkeys are disabled for this realm");
		}
		String pendingClientId = ClientKeyResolver.resolvePendingOAuth2ClientId(request, realm.name());
		String connectionError = checkPasskeyConnectionAllowed(realm, request, pendingClientId);
		if (connectionError != null) {
			recordFailureAudit(realm, request,
					"organization".equals(connectionError)
							? "Organization access denied for passkey login"
							: "Passkey login disabled for client: " + pendingClientId);
			return error(HttpStatus.FORBIDDEN,
					"organization".equals(connectionError)
							? "Organization access denied"
							: "Passkey sign-in is not enabled for this application");
		}

		boolean preventUserEnumeration = this.attackProtectionSettingsService != null
				&& this.attackProtectionSettingsService.getOrDefaults(realm.id()).preventUserEnumeration();
		User optionalUser = null;
		if (!preventUserEnumeration && body != null && body.username() != null && !body.username().isBlank()) {
			optionalUser = this.userService.findByUsername(realm.id(), body.username().trim()).orElse(null);
		}

		PasskeyAuthenticationStart start = this.passkeyService.beginAuthentication(
				realm, optionalUser, preventUserEnumeration);
		HttpSession session = request.getSession(true);
		session.setAttribute(PendingPasskeyChallenge.AUTHENTICATION_SESSION_ATTRIBUTE, start.pendingChallenge());

		return ResponseEntity.ok()
				.contentType(MediaType.APPLICATION_JSON)
				.body(start.optionsJson());
	}

	@PostMapping(value = "/verify", produces = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<?> verify(
			@RequestBody(required = false) String rawBody,
			HttpServletRequest request,
			HttpServletResponse response
	) {
		Realm realm = RealmContext.current();

		// Consume pending challenge from session immediately before any verification (prevents replay)
		PendingPasskeyChallenge pendingChallenge = consumeAuthenticationChallenge(request);

		if (!realm.enabled() || !realm.passkeysEnabled()) {
			return error(HttpStatus.FORBIDDEN, "Passkeys are disabled for this realm");
		}
		String pendingClientId = ClientKeyResolver.resolvePendingOAuth2ClientId(request, realm.name());
		String connectionError = checkPasskeyConnectionAllowed(realm, request, pendingClientId);
		if (connectionError != null) {
			recordFailureAudit(realm, request,
					"organization".equals(connectionError)
							? "Organization access denied for passkey login"
							: "Passkey login disabled for client: " + pendingClientId);
			String fallbackRedirect = "/realms/" + realm.name() + "/login?error=" + connectionError;
			String redirectUrl = SafeRedirectValidator.sanitizeRelativePath(
					request.getContextPath() + fallbackRedirect,
					fallbackRedirect
			);
			return ResponseEntity.status(HttpStatus.FORBIDDEN)
					.contentType(MediaType.APPLICATION_JSON)
					.body(new PasskeyWebDtos.PasskeyErrorResponse(
							HttpStatus.FORBIDDEN.value(),
							HttpStatus.FORBIDDEN.getReasonPhrase(),
							"organization".equals(connectionError)
									? "Organization access denied"
									: "Passkey sign-in is not enabled for this application",
							redirectUrl
					));
		}

		ExtractedVerifyPayload payload = extractVerifyPayload(rawBody);
		if (payload == null || payload.credentialJson() == null || payload.credentialJson().isBlank()) {
			recordFailureAudit(realm, request, "Missing passkey assertion payload");
			return error(HttpStatus.BAD_REQUEST, "Passkey assertion payload is required");
		}

		PasskeyAuthenticationResult authResult;
		try {
			authResult = this.passkeyService.completeAuthentication(
					realm, pendingChallenge, payload.credentialJson());
		}
		catch (PasskeyException ex) {
			recordFailureAudit(realm, request, ex.getMessage());
			return error(HttpStatus.UNAUTHORIZED, "Passkey authentication failed");
		}

		User user = authResult.user();
		if (realm.emailVerificationRequired() && !user.emailVerified()) {
			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.PASSKEY_LOGIN_FAILED,
					"PASSKEY",
					authResult.passkey().id().toString(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					"Email not verified"
			);
			String fallbackRedirect = "/realms/" + realm.name() + "/login?error=email_unverified";
			String redirectUrl = SafeRedirectValidator.sanitizeRelativePath(
					request.getContextPath() + fallbackRedirect,
					fallbackRedirect
			);
			return ResponseEntity.status(HttpStatus.FORBIDDEN)
					.contentType(MediaType.APPLICATION_JSON)
					.body(new PasskeyWebDtos.PasskeyErrorResponse(
							HttpStatus.FORBIDDEN.value(),
							HttpStatus.FORBIDDEN.getReasonPhrase(),
							"Email not verified",
							redirectUrl
					));
		}

		boolean uvVerified = authResult.uvVerified();
		String clientKey = ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService);
		HttpServletRequest effectiveRequest = withRedirectParamIfMissing(request, payload.redirectParam());
		String primaryCredentialId = !uvVerified && authResult.passkey().credentialId() != null
				? Base64.getUrlEncoder().withoutPadding().encodeToString(authResult.passkey().credentialId())
				: null;

		LoginCompletionResult completion = this.loginCompletionService.completeUserLogin(
				realm,
				user,
				uvVerified,
				!uvVerified,
				uvVerified
						? PendingMfaAuthentication.PrimaryAuthMethod.PASSKEY_UV
						: PendingMfaAuthentication.PrimaryAuthMethod.PASSKEY_NON_UV,
				primaryCredentialId,
				effectiveRequest,
				response
		);
		if (completion.isDenied() || (completion.authentication() == null && !completion.isMfaPending())) {
			recordFailureAudit(realm, request, "Organization access denied");
			return ResponseEntity.status(HttpStatus.FORBIDDEN)
					.contentType(MediaType.APPLICATION_JSON)
					.body(new PasskeyWebDtos.PasskeyErrorResponse(
							HttpStatus.FORBIDDEN.value(),
							HttpStatus.FORBIDDEN.getReasonPhrase(),
							"Organization access denied",
							completion.targetUrl()
					));
		}

		this.auditLogService.record(
				realm.id(),
				user.id(),
				user.username(),
				AuditAction.PASSKEY_LOGIN_SUCCESS,
				"PASSKEY",
				authResult.passkey().id().toString(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				"uv=" + uvVerified + ", status=" + completion.status().name()
		);
		this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.LOGIN_SUCCESS, clientKey, "passkey");

		return ResponseEntity.ok(new PasskeyWebDtos.PasskeyLoginVerifyResponse(
				completion.status().name(),
				completion.targetUrl(),
				uvVerified
		));
	}

	private @Nullable String checkPasskeyConnectionAllowed(
			Realm realm,
			HttpServletRequest request,
			@Nullable String pendingClientId
	) {
		ResolvedOrganizationAuthContext orgContext = this.organizationAuthContextService != null
				? this.organizationAuthContextService.resolveForClient(realm, request, pendingClientId)
				: null;
		if (pendingClientId == null
				&& (orgContext == null || orgContext.status() == ResolvedOrganizationAuthContext.Status.NONE)) {
			return null;
		}
		if (orgContext != null && (orgContext.isDenied() || orgContext.requiresDiscovery())) {
			return "organization";
		}
		EffectiveClientConnections policy =
				this.clientConnectionService.resolveEffectivePolicy(realm, pendingClientId);
		if (orgContext != null && orgContext.isActive() && this.organizationLookup != null) {
			policy = this.organizationLookup.intersectOrganizationConnections(
					realm, orgContext.organization().id(), policy);
		}
		return policy.passkeyAllowed() ? null : "connection_disabled";
	}

	private PendingPasskeyChallenge consumeAuthenticationChallenge(HttpServletRequest request) {
		HttpSession session = request.getSession(false);
		if (session == null) {
			return null;
		}
		Object attr = session.getAttribute(PendingPasskeyChallenge.AUTHENTICATION_SESSION_ATTRIBUTE);
		session.removeAttribute(PendingPasskeyChallenge.AUTHENTICATION_SESSION_ATTRIBUTE);
		return attr instanceof PendingPasskeyChallenge challenge ? challenge : null;
	}

	private ExtractedVerifyPayload extractVerifyPayload(String rawBody) {
		if (rawBody == null || rawBody.isBlank()) {
			return null;
		}
		try {
			JsonNode root = this.jsonMapper.readTree(rawBody);
			if (root == null || !root.isObject()) {
				return null;
			}
			String rd = root.hasNonNull("rd") ? root.get("rd").asString() : null;
			if (root.has("credential")) {
				JsonNode credNode = root.get("credential");
				if (credNode == null || credNode.isNull()) {
					return null;
				}
				String credJson = credNode.isString()
						? credNode.asString()
						: this.jsonMapper.writeValueAsString(credNode);
				return new ExtractedVerifyPayload(credJson, rd);
			}
			return new ExtractedVerifyPayload(rawBody, rd);
		}
		catch (RuntimeException ex) {
			return null;
		}
	}

	private void recordFailureAudit(Realm realm, HttpServletRequest request, String reason) {
		String safeDetails = reason != null && reason.length() > 120
				? reason.substring(0, 120)
				: reason;
		this.auditLogService.record(
				realm.id(),
				null,
				null,
				AuditAction.PASSKEY_LOGIN_FAILED,
				"PASSKEY",
				null,
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				safeDetails
		);
		this.securityEventRecorder.recordEvent(
				realm.id(),
				SecurityEventType.LOGIN_FAILURE,
				ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService),
				"passkey"
		);
	}

	private static HttpServletRequest withRedirectParamIfMissing(HttpServletRequest request, String bodyRd) {
		if (bodyRd == null || bodyRd.isBlank()) {
			return request;
		}
		String existingRd = request.getParameter(LoginCompletionService.FORWARD_AUTH_REDIRECT_PARAM);
		if (existingRd != null && !existingRd.isBlank()) {
			return request;
		}
		return new HttpServletRequestWrapper(request) {
			@Override
			public String getParameter(String name) {
				if (LoginCompletionService.FORWARD_AUTH_REDIRECT_PARAM.equals(name)) {
					return bodyRd;
				}
				return super.getParameter(name);
			}
		};
	}

	private static ResponseEntity<PasskeyWebDtos.PasskeyErrorResponse> error(HttpStatus status, String message) {
		return ResponseEntity.status(status)
				.contentType(MediaType.APPLICATION_JSON)
				.body(new PasskeyWebDtos.PasskeyErrorResponse(status.value(), status.getReasonPhrase(), message));
	}

	private record ExtractedVerifyPayload(String credentialJson, String redirectParam) {
	}

}
