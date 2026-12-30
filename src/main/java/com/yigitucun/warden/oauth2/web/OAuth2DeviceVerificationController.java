package com.yigitucun.warden.oauth2.web;

import java.security.Principal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.oauth2.infrastructure.OAuth2DeviceCodeSupport;
import com.yigitucun.warden.oauth2.infrastructure.WardenOAuth2AuthorizationService;
import com.yigitucun.warden.ratelimit.application.RateLimitResult;
import com.yigitucun.warden.ratelimit.application.RateLimiter;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataRetrievalFailureException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2DeviceCode;
import org.springframework.security.oauth2.core.OAuth2UserCode;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

/**
 * End-user verification and explicit consent controller for RFC 8628 Device Authorization Grant.
 * <p>
 * RFC 8628 §5.4 anti-phishing guarantee: {@code GET /realms/{realm}/oauth2/device_verification}
 * (even when {@code ?user_code=...} is prefilled via {@code verification_uri_complete}) MUST NEVER
 * auto-approve or mutate device authorization state. Approval or denial requires an explicit
 * CSRF-protected {@code POST}.
 */
@Controller
public class OAuth2DeviceVerificationController {

	private static final Logger log = LoggerFactory.getLogger(OAuth2DeviceVerificationController.class);
	private static final String DECISION_APPROVE = "approve";
	private static final String DECISION_DENY = "deny";
	private static final Set<String> KNOWN_SCOPES = Set.of(
			OidcScopes.PROFILE,
			OidcScopes.EMAIL,
			"groups",
			OidcScopes.ADDRESS,
			OidcScopes.PHONE,
			"offline_access"
	);

	private final OAuth2AuthorizationService authorizationService;
	private final WardenOAuth2AuthorizationService wardenAuthorizationService;
	private final RegisteredClientRepository registeredClientRepository;
	private final OAuth2ClientService clientService;
	private final AuditLogService auditLogService;
	private final RateLimiter rateLimiter;
	private final WardenLocalizer localizer;

	public OAuth2DeviceVerificationController(
			OAuth2AuthorizationService authorizationService,
			WardenOAuth2AuthorizationService wardenAuthorizationService,
			RegisteredClientRepository registeredClientRepository,
			OAuth2ClientService clientService,
			AuditLogService auditLogService,
			RateLimiter rateLimiter,
			WardenLocalizer localizer
	) {
		this.authorizationService = authorizationService;
		this.wardenAuthorizationService = wardenAuthorizationService;
		this.registeredClientRepository = registeredClientRepository;
		this.clientService = clientService;
		this.auditLogService = auditLogService;
		this.rateLimiter = rateLimiter;
		this.localizer = localizer;
	}

	@GetMapping("/realms/{realm}/oauth2/device_verification")
	public String showVerification(
			@RequestParam(name = OAuth2ParameterNames.USER_CODE, required = false) String userCode,
			@RequestParam(name = "activated", required = false) String activated,
			@RequestParam(name = "denied", required = false) String denied,
			@RequestParam(name = "error", required = false) String error,
			HttpServletRequest request,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);

		boolean isActivated = activated != null || request.getParameterMap().containsKey("activated");
		boolean isDenied = denied != null || request.getParameterMap().containsKey("denied");
		if (isActivated || isDenied) {
			populateBaseModel(model, realm, principal, "", isActivated, isDenied, false, false, csrfToken);
			return "pages/device_verification";
		}

		boolean invalidCodeError = StringUtils.hasText(error);
		if (StringUtils.hasText(userCode)) {
			PendingDeviceVerification pending = resolvePending(realm, userCode).orElse(null);
			if (pending != null) {
				populateConfirmationModel(model, realm, principal, pending, csrfToken);
				return "pages/device_verification";
			}
			invalidCodeError = true;
		}

		populateBaseModel(
				model,
				realm,
				principal,
				StringUtils.hasText(userCode) ? userCode.trim() : "",
				false,
				false,
				invalidCodeError,
				false,
				csrfToken
		);
		return "pages/device_verification";
	}

	@PostMapping("/realms/{realm}/oauth2/device_verification")
	public String handleVerification(
			@RequestParam(name = OAuth2ParameterNames.USER_CODE, defaultValue = "") String userCode,
			@RequestParam(name = "decision", required = false) String decision,
			HttpServletRequest request,
			HttpServletResponse response,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);

		// Additional per-user brute-force guard on top of RateLimitingFilter's per-IP bucket.
		String userLimitKey = "device-verify:" + realm.id() + ":" + principal.getUserId();
		RateLimitResult rateLimit = this.rateLimiter.tryAcquire(RateLimiter.BUCKET_AUTH, userLimitKey);
		if (!rateLimit.allowed()) {
			response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
			response.setHeader(HttpHeaders.RETRY_AFTER, Long.toString(Math.max(1L, rateLimit.retryAfterSeconds())));
			populateBaseModel(model, realm, principal, "", false, false, false, true, csrfToken);
			return "pages/device_verification";
		}

		PendingDeviceVerification pending = resolvePending(realm, userCode).orElse(null);
		if (pending == null) {
			return "redirect:/realms/" + realm.name() + "/oauth2/device_verification?error=invalid_code";
		}

		String normalizedDecision = decision != null ? decision.trim() : "";
		if (!StringUtils.hasText(normalizedDecision)) {
			// Step 1 submission: redirect to GET confirmation view (never auto-approves).
			return "redirect:/realms/" + realm.name() + "/oauth2/device_verification?user_code="
					+ pending.formattedUserCode();
		}

		if (DECISION_APPROVE.equals(normalizedDecision)) {
			approveDevice(realm, principal, authentication, pending, request);
			return "redirect:/realms/" + realm.name() + "/oauth2/device_verification?activated=true";
		}
		if (DECISION_DENY.equals(normalizedDecision)) {
			denyDevice(realm, principal, pending, request);
			return "redirect:/realms/" + realm.name() + "/oauth2/device_verification?denied=true";
		}

		return "redirect:/realms/" + realm.name() + "/oauth2/device_verification?error=invalid_code";
	}

	private void approveDevice(
			Realm realm,
			WardenUserDetails principal,
			Authentication authentication,
			PendingDeviceVerification pending,
			HttpServletRequest request
	) {
		OAuth2Authorization authorization = pending.authorization();
		OAuth2UserCode userCodeToken = authorization.getToken(OAuth2UserCode.class).getToken();

		OAuth2Authorization updated = OAuth2Authorization.from(authorization)
				.principalName(principal.getUsername())
				.attribute(Principal.class.getName(), authentication)
				.authorizedScopes(pending.requestedScopes())
				.invalidate(userCodeToken)
				.build();
		this.authorizationService.save(updated);

		recordAudit(
				realm,
				principal,
				AuditAction.DEVICE_AUTHORIZATION_APPROVED,
				pending.client().clientId(),
				pending.requestedScopes(),
				request
		);
	}

	private void denyDevice(
			Realm realm,
			WardenUserDetails principal,
			PendingDeviceVerification pending,
			HttpServletRequest request
	) {
		OAuth2Authorization authorization = pending.authorization();
		OAuth2UserCode userCodeToken = authorization.getToken(OAuth2UserCode.class).getToken();
		OAuth2DeviceCode deviceCodeToken = authorization.getToken(OAuth2DeviceCode.class).getToken();

		OAuth2Authorization updated = OAuth2Authorization.from(authorization)
				.invalidate(userCodeToken)
				.invalidate(deviceCodeToken)
				.build();
		this.authorizationService.save(updated);
		this.wardenAuthorizationService.markDeviceDenied(realm.id(), authorization.getId());

		recordAudit(
				realm,
				principal,
				AuditAction.DEVICE_AUTHORIZATION_DENIED,
				pending.client().clientId(),
				pending.requestedScopes(),
				request
		);
	}

	private void recordAudit(
			Realm realm,
			WardenUserDetails principal,
			AuditAction action,
			String clientId,
			Set<String> scopes,
			HttpServletRequest request
	) {
		try {
			List<String> sortedScopes = new ArrayList<>(scopes);
			Collections.sort(sortedScopes);
			// NEVER log raw device_code or user_code values.
			String details = "clientId=" + clientId
					+ ", userId=" + principal.getUserId()
					+ ", scopes=" + String.join(" ", sortedScopes);
			this.auditLogService.record(
					realm.id(),
					principal.getUserId(),
					principal.getUsername(),
					action,
					"OAUTH2_DEVICE",
					clientId,
					request.getRemoteAddr(),
					request.getHeader(HttpHeaders.USER_AGENT),
					details
			);
		}
		catch (RuntimeException ex) {
			log.warn("Failed to record device authorization audit event for action={}", action, ex);
		}
	}

	private java.util.Optional<PendingDeviceVerification> resolvePending(Realm realm, @Nullable String rawUserCode) {
		String normalizedCode = OAuth2DeviceCodeSupport.normalizeUserCode(rawUserCode);
		if (normalizedCode == null) {
			return java.util.Optional.empty();
		}

		OAuth2Authorization authorization;
		try {
			authorization = this.authorizationService.findByToken(
					normalizedCode, OAuth2DeviceCodeSupport.USER_CODE_TOKEN_TYPE);
		}
		catch (DataRetrievalFailureException ex) {
			// Client may have been disabled or removed after issuing the code; fail cleanly without leaking state.
			return java.util.Optional.empty();
		}
		if (authorization == null) {
			return java.util.Optional.empty();
		}

		OAuth2Authorization.Token<OAuth2UserCode> userCodeWrapper = authorization.getToken(OAuth2UserCode.class);
		OAuth2Authorization.Token<OAuth2DeviceCode> deviceCodeWrapper = authorization.getToken(OAuth2DeviceCode.class);
		Instant now = Instant.now();
		if (userCodeWrapper == null
				|| deviceCodeWrapper == null
				|| userCodeWrapper.isInvalidated()
				|| deviceCodeWrapper.isInvalidated()
				|| isExpired(userCodeWrapper, now)
				|| isExpired(deviceCodeWrapper, now)
				|| this.wardenAuthorizationService.isDeviceDenied(realm.id(), authorization.getId())) {
			return java.util.Optional.empty();
		}

		RegisteredClient registeredClient =
				this.registeredClientRepository.findById(authorization.getRegisteredClientId());
		if (registeredClient == null) {
			return java.util.Optional.empty();
		}

		UUID clientUuid;
		try {
			clientUuid = UUID.fromString(authorization.getRegisteredClientId());
		}
		catch (IllegalArgumentException ex) {
			return java.util.Optional.empty();
		}
		OAuth2Client client = this.clientService.findById(realm.id(), clientUuid)
				.filter(OAuth2Client::enabled)
				.orElse(null);
		if (client == null) {
			return java.util.Optional.empty();
		}

		Set<String> requestedScopes = extractRequestedScopes(authorization, registeredClient);
		return java.util.Optional.of(
				new PendingDeviceVerification(authorization, registeredClient, client, normalizedCode, requestedScopes));
	}

	private void populateConfirmationModel(
			Model model,
			Realm realm,
			WardenUserDetails principal,
			PendingDeviceVerification pending,
			CsrfToken csrfToken
	) {
		populateBaseModel(model, realm, principal, pending.formattedUserCode(), false, false, false, false, csrfToken);
		String clientDisplayName = StringUtils.hasText(pending.client().clientName())
				? pending.client().clientName()
				: pending.client().clientId();
		boolean openidRequested = pending.requestedScopes().contains(OidcScopes.OPENID);
		List<ConsentScopeOption> scopeOptions = new ArrayList<>();
		for (String scope : pending.requestedScopes()) {
			if (OidcScopes.OPENID.equals(scope)) {
				continue;
			}
			scopeOptions.add(toScopeOption(scope));
		}
		model.addAttribute("pendingConfirmation", true);
		model.addAttribute("clientId", pending.client().clientId());
		model.addAttribute("clientName", clientDisplayName);
		model.addAttribute("openidRequested", openidRequested);
		model.addAttribute("scopeOptions", scopeOptions);
	}

	private void populateBaseModel(
			Model model,
			Realm realm,
			WardenUserDetails principal,
			String userCode,
			boolean activated,
			boolean denied,
			boolean invalidCodeError,
			boolean rateLimitedError,
			CsrfToken csrfToken
	) {
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("principalName", principal.getUsername());
		model.addAttribute("userCode", userCode);
		model.addAttribute("activated", activated);
		model.addAttribute("denied", denied);
		model.addAttribute("invalidCodeError", invalidCodeError);
		model.addAttribute("rateLimitedError", rateLimitedError);
		model.addAttribute("pendingConfirmation", false);
		model.addAttribute("clientId", "");
		model.addAttribute("clientName", "");
		model.addAttribute("openidRequested", false);
		model.addAttribute("scopeOptions", List.of());
		model.addAttribute("formAction", "/realms/" + realm.name() + "/oauth2/device_verification");
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
	}

	private ConsentScopeOption toScopeOption(String scope) {
		if (KNOWN_SCOPES.contains(scope)) {
			return new ConsentScopeOption(
					scope,
					this.localizer.text("consent.scope." + scope + ".label"),
					this.localizer.text("consent.scope." + scope + ".description")
			);
		}
		return new ConsentScopeOption(
				scope,
				scope,
				this.localizer.text("consent.scope.custom.description")
		);
	}

	@SuppressWarnings("unchecked")
	private static Set<String> extractRequestedScopes(
			OAuth2Authorization authorization,
			RegisteredClient registeredClient
	) {
		Object scopeAttr = authorization.getAttribute(OAuth2ParameterNames.SCOPE);
		Set<String> result = new LinkedHashSet<>();
		if (scopeAttr instanceof Collection<?> rawScopes) {
			for (Object rawScope : rawScopes) {
				if (rawScope instanceof String scope
						&& StringUtils.hasText(scope)
						&& registeredClient.getScopes().contains(scope)) {
					result.add(scope);
				}
			}
		}
		return result;
	}

	private static boolean isExpired(OAuth2Authorization.Token<?> token, Instant now) {
		if (token.isExpired()) {
			return true;
		}
		Instant expiresAt = token.getToken().getExpiresAt();
		return expiresAt != null && !now.isBefore(expiresAt);
	}

	private static WardenUserDetails requirePrincipalInRealm(Authentication authentication, Realm realm) {
		if (authentication == null || !(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Authentication required");
		}
		if (!realm.id().equals(userDetails.getRealmId())) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Cross-realm device verification access denied");
		}
		return userDetails;
	}

	private record PendingDeviceVerification(
			OAuth2Authorization authorization,
			RegisteredClient registeredClient,
			OAuth2Client client,
			String formattedUserCode,
			Set<String> requestedScopes
	) {
	}

}
