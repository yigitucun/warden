package com.yigitucun.warden.security.web;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.application.ClientKeyResolver;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.EffectiveClientConnections;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.idp.application.ExternalOAuthClient;
import com.yigitucun.warden.idp.application.ExternalUserProfile;
import com.yigitucun.warden.idp.application.FederatedAuthenticationException;
import com.yigitucun.warden.idp.application.FederatedIdentityConflictException;
import com.yigitucun.warden.idp.application.FederatedIdentityService;
import com.yigitucun.warden.idp.application.FederatedIdentityService.ResolutionResult;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.BrokerAuthorizationRequest;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService.ResolvedOrganizationAuthContext;
import com.yigitucun.warden.organization.application.OrganizationDomainLookup;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.ratelimit.application.RateLimitResult;
import com.yigitucun.warden.ratelimit.application.RateLimiter;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.application.LoginCompletionResult;
import com.yigitucun.warden.security.application.LoginCompletionService;
import com.yigitucun.warden.web.SafeRedirectValidator;
import com.yigitucun.warden.security.domain.PendingHomeRealmLogin;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;
import org.springframework.web.util.UriComponentsBuilder;

@Controller
public class BrokerLoginController {

	private static final int TOKEN_BYTE_LENGTH = 32;

	private final IdentityProviderService identityProviderService;
	private final FederatedIdentityService federatedIdentityService;
	private final ExternalOAuthClient externalOAuthClient;
	private final LoginCompletionService loginCompletionService;
	private final AuditLogService auditLogService;
	private final RateLimiter rateLimiter;
	private final AttackProtectionPolicyService attackProtectionPolicyService;
	private final SecurityEventRecorder securityEventRecorder;
	private final OAuth2ClientService oauth2ClientService;
	private final ClientConnectionService clientConnectionService;
	private final @Nullable OrganizationAuthContextService organizationAuthContextService;
	private final @Nullable OrganizationLookup organizationLookup;
	private final @Nullable OrganizationDomainLookup organizationDomainLookup;
	private final SecureRandom secureRandom;
	private final Clock clock;

	public BrokerLoginController(
			IdentityProviderService identityProviderService,
			FederatedIdentityService federatedIdentityService,
			ExternalOAuthClient externalOAuthClient,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			RateLimiter rateLimiter,
			AttackProtectionPolicyService attackProtectionPolicyService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			ClientConnectionService clientConnectionService
	) {
		this(
				identityProviderService,
				federatedIdentityService,
				externalOAuthClient,
				loginCompletionService,
				auditLogService,
				rateLimiter,
				attackProtectionPolicyService,
				securityEventRecorder,
				oauth2ClientService,
				clientConnectionService,
				null,
				null,
				null,
				new SecureRandom(),
				Clock.systemUTC()
		);
	}

	public BrokerLoginController(
			IdentityProviderService identityProviderService,
			FederatedIdentityService federatedIdentityService,
			ExternalOAuthClient externalOAuthClient,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			RateLimiter rateLimiter,
			AttackProtectionPolicyService attackProtectionPolicyService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			ClientConnectionService clientConnectionService,
			@Nullable OrganizationAuthContextService organizationAuthContextService,
			@Nullable OrganizationLookup organizationLookup
	) {
		this(
				identityProviderService,
				federatedIdentityService,
				externalOAuthClient,
				loginCompletionService,
				auditLogService,
				rateLimiter,
				attackProtectionPolicyService,
				securityEventRecorder,
				oauth2ClientService,
				clientConnectionService,
				organizationAuthContextService,
				organizationLookup,
				null,
				new SecureRandom(),
				Clock.systemUTC()
		);
	}

	@Autowired
	public BrokerLoginController(
			IdentityProviderService identityProviderService,
			FederatedIdentityService federatedIdentityService,
			ExternalOAuthClient externalOAuthClient,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			RateLimiter rateLimiter,
			AttackProtectionPolicyService attackProtectionPolicyService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			ClientConnectionService clientConnectionService,
			@Nullable OrganizationAuthContextService organizationAuthContextService,
			@Nullable OrganizationLookup organizationLookup,
			@Nullable OrganizationDomainLookup organizationDomainLookup
	) {
		this(
				identityProviderService,
				federatedIdentityService,
				externalOAuthClient,
				loginCompletionService,
				auditLogService,
				rateLimiter,
				attackProtectionPolicyService,
				securityEventRecorder,
				oauth2ClientService,
				clientConnectionService,
				organizationAuthContextService,
				organizationLookup,
				organizationDomainLookup,
				new SecureRandom(),
				Clock.systemUTC()
		);
	}

	BrokerLoginController(
			IdentityProviderService identityProviderService,
			FederatedIdentityService federatedIdentityService,
			ExternalOAuthClient externalOAuthClient,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			SecureRandom secureRandom,
			Clock clock
	) {
		this(
				identityProviderService,
				federatedIdentityService,
				externalOAuthClient,
				loginCompletionService,
				auditLogService,
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				secureRandom,
				clock
		);
	}

	BrokerLoginController(
			IdentityProviderService identityProviderService,
			FederatedIdentityService federatedIdentityService,
			ExternalOAuthClient externalOAuthClient,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			RateLimiter rateLimiter,
			SecureRandom secureRandom,
			Clock clock
	) {
		this(
				identityProviderService,
				federatedIdentityService,
				externalOAuthClient,
				loginCompletionService,
				auditLogService,
				rateLimiter,
				null,
				null,
				null,
				null,
				null,
				null,
				null,
				secureRandom,
				clock
		);
	}

	BrokerLoginController(
			IdentityProviderService identityProviderService,
			FederatedIdentityService federatedIdentityService,
			ExternalOAuthClient externalOAuthClient,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			RateLimiter rateLimiter,
			AttackProtectionPolicyService attackProtectionPolicyService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			ClientConnectionService clientConnectionService,
			SecureRandom secureRandom,
			Clock clock
	) {
		this(
				identityProviderService,
				federatedIdentityService,
				externalOAuthClient,
				loginCompletionService,
				auditLogService,
				rateLimiter,
				attackProtectionPolicyService,
				securityEventRecorder,
				oauth2ClientService,
				clientConnectionService,
				null,
				null,
				null,
				secureRandom,
				clock
		);
	}

	BrokerLoginController(
			IdentityProviderService identityProviderService,
			FederatedIdentityService federatedIdentityService,
			ExternalOAuthClient externalOAuthClient,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			RateLimiter rateLimiter,
			AttackProtectionPolicyService attackProtectionPolicyService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			ClientConnectionService clientConnectionService,
			@Nullable OrganizationAuthContextService organizationAuthContextService,
			@Nullable OrganizationLookup organizationLookup,
			SecureRandom secureRandom,
			Clock clock
	) {
		this(
				identityProviderService,
				federatedIdentityService,
				externalOAuthClient,
				loginCompletionService,
				auditLogService,
				rateLimiter,
				attackProtectionPolicyService,
				securityEventRecorder,
				oauth2ClientService,
				clientConnectionService,
				organizationAuthContextService,
				organizationLookup,
				null,
				secureRandom,
				clock
		);
	}

	BrokerLoginController(
			IdentityProviderService identityProviderService,
			FederatedIdentityService federatedIdentityService,
			ExternalOAuthClient externalOAuthClient,
			LoginCompletionService loginCompletionService,
			AuditLogService auditLogService,
			RateLimiter rateLimiter,
			AttackProtectionPolicyService attackProtectionPolicyService,
			SecurityEventRecorder securityEventRecorder,
			OAuth2ClientService oauth2ClientService,
			ClientConnectionService clientConnectionService,
			@Nullable OrganizationAuthContextService organizationAuthContextService,
			@Nullable OrganizationLookup organizationLookup,
			@Nullable OrganizationDomainLookup organizationDomainLookup,
			SecureRandom secureRandom,
			Clock clock
	) {
		this.identityProviderService = identityProviderService;
		this.federatedIdentityService = federatedIdentityService;
		this.externalOAuthClient = externalOAuthClient;
		this.loginCompletionService = loginCompletionService;
		this.auditLogService = auditLogService;
		this.rateLimiter = rateLimiter;
		this.attackProtectionPolicyService = attackProtectionPolicyService;
		this.securityEventRecorder = securityEventRecorder;
		this.oauth2ClientService = oauth2ClientService;
		this.clientConnectionService = clientConnectionService;
		this.organizationAuthContextService = organizationAuthContextService;
		this.organizationLookup = organizationLookup;
		this.organizationDomainLookup = organizationDomainLookup;
		this.secureRandom = secureRandom;
		this.clock = clock;
	}

	@GetMapping("/realms/{realm}/broker/{alias}/login")
	public void initiateLogin(
			@PathVariable("alias") String alias,
			HttpServletRequest request,
			HttpServletResponse response
	) throws IOException {
		Realm realm = RealmContext.current();
		IdentityProvider provider = this.identityProviderService.findByAlias(realm.id(), alias)
				.filter(IdentityProvider::enabled)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Identity provider not available"));

		String pendingClientId = ClientKeyResolver.resolvePendingOAuth2ClientId(request, realm.name());
		String connectionError = checkConnectionAllowed(realm, request, pendingClientId, provider);
		if (connectionError != null) {
			recordFailure(realm, provider, provider.alias(), connectionError, request);
			redirectToLoginError(realm, request, response, connectionError);
			return;
		}

		String state = generateRandomToken();
		String nonce = provider.isOidc() ? generateRandomToken() : null;
		String codeVerifier = provider.preset().isPkceEnabled() ? generateRandomToken() : null;
		String codeChallenge = codeVerifier != null ? BrokerAuthorizationRequest.computeS256CodeChallenge(codeVerifier) : null;
		String callbackUri = ServletUriComponentsBuilder.fromCurrentContextPath()
				.path("/realms/{realm}/broker/{alias}/callback")
				.buildAndExpand(realm.name(), provider.alias())
				.toUriString();

		BrokerAuthorizationRequest authRequest = new BrokerAuthorizationRequest(
				realm.id(),
				provider.id(),
				provider.alias(),
				state,
				nonce,
				codeVerifier,
				callbackUri,
				Instant.now(this.clock),
				pendingClientId
		);
		HttpSession session = request.getSession(true);
		PendingHomeRealmLogin pendingHrd = resolvePendingHomeRealmLogin(session, realm.id(), pendingClientId);
		String loginHint = pendingHrd != null ? sanitizeLoginHint(pendingHrd.loginHint()) : null;
		if (pendingHrd != null
				&& pendingHrd.step() == PendingHomeRealmLogin.Step.ORGANIZATION_CHOOSER
				&& pendingHrd.organizationId() != null) {
			this.auditLogService.record(
					realm.id(),
					null,
					null,
					AuditAction.HOME_REALM_DISCOVERY_ROUTED,
					"IDENTITY_PROVIDER",
					provider.id().toString(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					"provider=" + provider.alias() + ", mode=chooser"
			);
		}
		session.setAttribute(BrokerAuthorizationRequest.SESSION_ATTRIBUTE, authRequest);

		UriComponentsBuilder uriBuilder = UriComponentsBuilder
				.fromUriString(provider.effectiveAuthorizationUri())
				.queryParam("response_type", "code")
				.queryParam("client_id", provider.clientId())
				.queryParam("redirect_uri", callbackUri)
				.queryParam("scope", provider.scopes())
				.queryParam("state", state);
		if (nonce != null) {
			uriBuilder.queryParam("nonce", nonce);
		}
		if (codeChallenge != null) {
			uriBuilder.queryParam("code_challenge", codeChallenge);
			uriBuilder.queryParam("code_challenge_method", "S256");
		}

		String targetUrl = uriBuilder.encode().build().toUriString();
		if (provider.isOidc() && loginHint != null) {
			targetUrl = targetUrl + "&login_hint=" + URLEncoder.encode(loginHint, StandardCharsets.UTF_8);
		}

		response.sendRedirect(targetUrl);
	}

	@GetMapping("/realms/{realm}/broker/{alias}/callback")
	public void handleCallback(
			@PathVariable("alias") String alias,
			@RequestParam(name = "code", required = false) String code,
			@RequestParam(name = "state", required = false) String state,
			@RequestParam(name = "error", required = false) String error,
			HttpServletRequest request,
			HttpServletResponse response
	) throws IOException {
		Realm realm = RealmContext.current();
		HttpSession existingSession = request.getSession(false);
		BrokerAuthorizationRequest pendingRequest = consumePendingRequest(existingSession);

		IdentityProvider provider = this.identityProviderService.findByAlias(realm.id(), alias)
				.filter(IdentityProvider::enabled)
				.orElse(null);
		if (provider == null) {
			if (pendingRequest != null && pendingRequest.isLink()) {
				handleFailedLinkCallback(realm, null, sanitizeAlias(alias), "provider_unavailable", "provider_unavailable", request, response);
				return;
			}
			handleFailedCallback(realm, null, sanitizeAlias(alias), "provider_unavailable", request, response);
			return;
		}

		if (pendingRequest != null && pendingRequest.isLink()) {
			handleLinkCallback(realm, provider, pendingRequest, code, state, error, request, response);
			return;
		}

		String savedClientId = ClientKeyResolver.resolvePendingOAuth2ClientId(request, realm.name());
		String savedConnectionError = checkConnectionAllowed(realm, request, savedClientId, provider);
		if (savedConnectionError != null) {
			handleFailedCallback(
					realm, provider, provider.alias(), savedConnectionError, request, response, savedConnectionError);
			return;
		}

		if (error != null && !error.isBlank()) {
			handleFailedCallback(realm, provider, provider.alias(), "provider_error", request, response);
			return;
		}

		Instant now = Instant.now(this.clock);
		if (!isValidState(pendingRequest, realm, provider, state, now)) {
			handleFailedCallback(realm, provider, provider.alias(), "invalid_state", request, response);
			return;
		}

		String initiatedClientId = pendingRequest.oauth2ClientId();
		if (initiatedClientId != null && !initiatedClientId.equals(savedClientId)) {
			String initiatedError = checkConnectionAllowed(realm, request, initiatedClientId, provider);
			if (initiatedError != null) {
				handleFailedCallback(
						realm, provider, provider.alias(), initiatedError, request, response, initiatedError);
				return;
			}
		}

		if (code == null || code.isBlank()) {
			handleFailedCallback(realm, provider, provider.alias(), "missing_code", request, response);
			return;
		}

		ExternalUserProfile profile;
		User user;
		boolean autoLinked;
		boolean newlyCreated;
		try {
			String clientSecret = this.identityProviderService.decryptClientSecret(provider);
			profile = this.externalOAuthClient.exchangeCodeForProfile(
					provider,
					clientSecret,
					code,
					pendingRequest.redirectUri(),
					pendingRequest.nonce(),
					pendingRequest.codeVerifier()
			);
			ResolutionResult resolution = this.federatedIdentityService.resolveOrProvisionUserWithOutcome(
					realm, provider, profile);
			user = resolution.user();
			autoLinked = resolution.autoLinked();
			newlyCreated = resolution.newlyCreated();
		}
		catch (FederatedAuthenticationException ex) {
			handleFailedCallback(realm, provider, provider.alias(), ex.getAuditReason(), request, response);
			return;
		}

		if (autoLinked) {
			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.FEDERATED_IDENTITY_LINKED,
					"USER",
					user.id().toString(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					"provider=" + provider.alias()
							+ ", providerId=" + provider.id()
							+ ", targetUserId=" + user.id()
							+ ", autoLinked=true"
			);
		}

		if (!user.enabled()) {
			recordFailure(realm, provider, provider.alias(), "user_disabled", request);
			redirectToLoginError(realm, request, response);
			return;
		}
		if (realm.emailVerificationRequired() && !user.emailVerified()) {
			recordFailure(realm, provider, provider.alias(), "email_unverified", request);
			redirectToLoginError(realm, request, response);
			return;
		}
		boolean accountLocked = this.attackProtectionPolicyService != null
				? this.attackProtectionPolicyService.isAccountLocked(realm.id(), user)
				: (realm.bruteForceEnabled() && user.isLocked(now));
		if (accountLocked) {
			recordFailure(realm, provider, provider.alias(), "account_locked", request);
			redirectToLoginError(realm, request, response);
			return;
		}

		if (newlyCreated
				&& this.organizationAuthContextService != null
				&& this.organizationLookup != null
				&& this.organizationDomainLookup != null
				&& profile.emailVerified()
				&& profile.email() != null) {
			ResolvedOrganizationAuthContext orgContext = this.organizationAuthContextService.resolveForClient(
					realm, request, savedClientId);
			if (orgContext != null && orgContext.isActive()) {
				Organization org = orgContext.organization();
				boolean domainMatches = this.organizationDomainLookup.discoverByEmail(realm.id(), profile.email())
						.map(matched -> matched.id().equals(org.id()))
						.orElse(false);
				if (domainMatches) {
					this.organizationLookup.ensureMemberWithOrgRoles(realm.id(), org.id(), user.id(), List.of());
					this.auditLogService.record(
							realm.id(),
							user.id(),
							user.username(),
							AuditAction.ORGANIZATION_MEMBER_ADDED,
							"ORGANIZATION",
							org.publicId(),
							request.getRemoteAddr(),
							request.getHeader("User-Agent"),
							"org=" + org.publicId() + " user=" + user.username()
									+ " source=jit_sso provider=" + provider.alias()
					);
				}
			}
		}

		String clientKey = ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService);
		LoginCompletionResult result = this.loginCompletionService.completeUserLogin(
				realm,
				user,
				false,
				true,
				PendingMfaAuthentication.PrimaryAuthMethod.FEDERATED_IDP,
				null,
				request,
				response
		);
		if (result.isDenied() || (result.authentication() == null && !result.isMfaPending())) {
			recordFailure(realm, provider, provider.alias(), "organization_access_denied", request);
			String deniedTarget = SafeRedirectValidator.resolvePostLoginRedirect(
					result.targetUrl(),
					result.externalRedirect(),
					request.getContextPath() + "/realms/" + realm.name() + "/login?error=organization"
			);
			response.sendRedirect(deniedTarget);
			return;
		}

		String details = result.isMfaPending()
				? "provider=" + provider.alias() + ", mfaPending=true"
				: "provider=" + provider.alias();
		this.auditLogService.record(
				realm.id(),
				user.id(),
				user.username(),
				AuditAction.FEDERATED_LOGIN_SUCCESS,
				"IDENTITY_PROVIDER",
				provider.id().toString(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				details
		);
		if (this.securityEventRecorder != null) {
			this.securityEventRecorder.recordEvent(realm.id(), SecurityEventType.LOGIN_SUCCESS, clientKey, provider.alias());
		}

		String redirectTarget = SafeRedirectValidator.resolvePostLoginRedirect(
				result.targetUrl(),
				result.externalRedirect(),
				request.getContextPath() + "/"
		);
		response.sendRedirect(redirectTarget);
	}

	private void handleLinkCallback(
			Realm realm,
			IdentityProvider provider,
			BrokerAuthorizationRequest pendingRequest,
			@Nullable String code,
			@Nullable String state,
			@Nullable String error,
			HttpServletRequest request,
			HttpServletResponse response
	) throws IOException {
		Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
		if (authentication == null
				|| !authentication.isAuthenticated()
				|| !(authentication.getPrincipal() instanceof WardenUserDetails principal)) {
			recordFailure(realm, provider, provider.alias(), "link_unauthenticated", request);
			response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login?error");
			return;
		}

		Instant now = Instant.now(this.clock);
		if (!realm.id().equals(principal.getRealmId())
				|| pendingRequest.linkingUserId() == null
				|| !pendingRequest.linkingUserId().equals(principal.getUserId())) {
			handleFailedLinkCallback(realm, provider, provider.alias(), "link_session_mismatch", "invalid_state", request, response);
			return;
		}

		if (!isValidState(pendingRequest, realm, provider, state, now)) {
			handleFailedLinkCallback(realm, provider, provider.alias(), "link_invalid_state", "invalid_state", request, response);
			return;
		}

		if (!realm.allowSelfServiceAccountLinking()) {
			handleFailedLinkCallback(realm, provider, provider.alias(), "self_service_linking_disabled", "disabled", request, response);
			return;
		}

		if (error != null && !error.isBlank()) {
			handleFailedLinkCallback(realm, provider, provider.alias(), "link_provider_error", "failed", request, response);
			return;
		}

		if (code == null || code.isBlank()) {
			handleFailedLinkCallback(realm, provider, provider.alias(), "link_missing_code", "failed", request, response);
			return;
		}

		try {
			String clientSecret = this.identityProviderService.decryptClientSecret(provider);
			ExternalUserProfile profile = this.externalOAuthClient.exchangeCodeForProfile(
					provider,
					clientSecret,
					code,
					pendingRequest.redirectUri(),
					pendingRequest.nonce(),
					pendingRequest.codeVerifier()
			);
			this.federatedIdentityService.linkAuthenticatedUserIdentity(
					realm, provider, principal.getUserId(), profile);
		}
		catch (FederatedIdentityConflictException ex) {
			String errorCode = "already_linked_other_user".equals(ex.getReason())
					? "conflict_other_user"
					: "already_linked";
			handleFailedLinkCallback(realm, provider, provider.alias(), ex.getReason(), errorCode, request, response);
			return;
		}
		catch (FederatedAuthenticationException ex) {
			handleFailedLinkCallback(realm, provider, provider.alias(), ex.getAuditReason(), "failed", request, response);
			return;
		}

		this.auditLogService.record(
				realm.id(),
				principal.getUserId(),
				principal.getUsername(),
				AuditAction.FEDERATED_IDENTITY_LINKED,
				"USER",
				principal.getUserId().toString(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				"provider=" + provider.alias()
						+ ", providerId=" + provider.id()
						+ ", targetUserId=" + principal.getUserId()
		);
		response.sendRedirect(
				request.getContextPath() + "/realms/" + realm.name()
						+ "/account?tab=general&linkStatus=linked&linkProvider=" + provider.alias()
		);
	}

	private void handleFailedLinkCallback(
			Realm realm,
			@Nullable IdentityProvider provider,
			String providerAlias,
			String reason,
			String errorParam,
			HttpServletRequest request,
			HttpServletResponse response
	) throws IOException {
		this.auditLogService.record(
				realm.id(),
				null,
				null,
				AuditAction.FEDERATED_LOGIN_FAILURE,
				"IDENTITY_PROVIDER",
				provider != null ? provider.id().toString() : providerAlias,
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				"flow=link, provider=" + providerAlias + ", reason=" + reason
		);
		response.sendRedirect(
				request.getContextPath() + "/realms/" + realm.name()
						+ "/account?tab=general&linkError=" + errorParam
		);
	}

	private @Nullable String checkConnectionAllowed(
			Realm realm,
			HttpServletRequest request,
			@Nullable String clientId,
			IdentityProvider provider
	) {
		if (this.clientConnectionService == null) {
			return null;
		}
		ResolvedOrganizationAuthContext orgContext = this.organizationAuthContextService != null
				? this.organizationAuthContextService.resolveForClient(realm, request, clientId)
				: null;
		if (clientId == null
				&& (orgContext == null || orgContext.status() == ResolvedOrganizationAuthContext.Status.NONE)) {
			return null;
		}
		if (orgContext != null && (orgContext.isDenied() || orgContext.requiresDiscovery())) {
			return "organization";
		}
		EffectiveClientConnections policy = this.clientConnectionService.resolveEffectivePolicy(realm, clientId);
		if (orgContext != null && orgContext.isActive() && this.organizationLookup != null) {
			policy = this.organizationLookup.intersectOrganizationConnections(
					realm, orgContext.organization().id(), policy);
		}
		return policy.isIdentityProviderAllowed(provider.id()) ? null : "connection_disabled";
	}

	private String generateRandomToken() {
		byte[] bytes = new byte[TOKEN_BYTE_LENGTH];
		this.secureRandom.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	private @Nullable PendingHomeRealmLogin resolvePendingHomeRealmLogin(
			@Nullable HttpSession session,
			java.util.UUID realmId,
			@Nullable String pendingClientId
	) {
		if (session == null) {
			return null;
		}
		Object attr = session.getAttribute(PendingHomeRealmLogin.SESSION_ATTRIBUTE);
		if (!(attr instanceof PendingHomeRealmLogin pending)) {
			return null;
		}
		if (pending.isExpired(Instant.now(this.clock)) || !pending.matches(realmId, pendingClientId)) {
			return null;
		}
		return pending;
	}

	private static @Nullable String sanitizeLoginHint(@Nullable String raw) {
		if (raw == null) {
			return null;
		}
		String trimmed = raw.trim();
		if (trimmed.isEmpty() || trimmed.length() > 254) {
			return null;
		}
		for (int i = 0; i < trimmed.length(); i++) {
			char c = trimmed.charAt(i);
			if (Character.isISOControl(c) || Character.isWhitespace(c)) {
				return null;
			}
		}
		return trimmed;
	}

	private static BrokerAuthorizationRequest consumePendingRequest(HttpSession session) {
		if (session == null) {
			return null;
		}
		Object attr = session.getAttribute(BrokerAuthorizationRequest.SESSION_ATTRIBUTE);
		session.removeAttribute(BrokerAuthorizationRequest.SESSION_ATTRIBUTE);
		if (attr instanceof BrokerAuthorizationRequest authReq) {
			return authReq;
		}
		return null;
	}

	private static boolean isValidState(
			BrokerAuthorizationRequest pending,
			Realm realm,
			IdentityProvider provider,
			String receivedState,
			Instant now
	) {
		if (pending == null || pending.isExpired(now)) {
			return false;
		}
		if (!realm.id().equals(pending.realmId())
				|| !provider.id().equals(pending.providerId())
				|| !provider.alias().equals(pending.alias())) {
			return false;
		}
		if (receivedState == null || receivedState.isBlank() || pending.state() == null) {
			return false;
		}
		return MessageDigest.isEqual(
				pending.state().getBytes(StandardCharsets.UTF_8),
				receivedState.getBytes(StandardCharsets.UTF_8)
		);
	}

	/**
	 * Rate-limits only failed/invalid callback attempts using the existing {@code auth} bucket
	 * (zero extra rate-limiter memory budget) so valid callbacks from users behind corporate NATs
	 * are never blocked while invalid-state floods are throttled with HTTP 429.
	 */
	private void handleFailedCallback(
			Realm realm,
			IdentityProvider provider,
			String providerAlias,
			String reason,
			HttpServletRequest request,
			HttpServletResponse response
	) throws IOException {
		handleFailedCallback(realm, provider, providerAlias, reason, request, response, null);
	}

	private void handleFailedCallback(
			Realm realm,
			IdentityProvider provider,
			String providerAlias,
			String reason,
			HttpServletRequest request,
			HttpServletResponse response,
			String errorParam
	) throws IOException {
		if (this.rateLimiter != null && this.rateLimiter.isEnabled()) {
			String clientIp = request.getRemoteAddr();
			RateLimitResult decision = this.rateLimiter.tryAcquire(RateLimiter.BUCKET_AUTH, clientIp);
			if (!decision.allowed()) {
				if (decision.firstRejection()) {
					this.auditLogService.record(
							realm.id(),
							null,
							null,
							AuditAction.RATE_LIMIT_EXCEEDED,
							"RATE_LIMIT",
							RateLimiter.BUCKET_AUTH,
							clientIp,
							request.getHeader(HttpHeaders.USER_AGENT),
							"bucket=" + RateLimiter.BUCKET_AUTH + ", endpoint=/realms/" + realm.name()
									+ "/broker/" + providerAlias + "/callback"
					);
				}
				long retryAfter = Math.max(1L, decision.retryAfterSeconds());
				response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
				response.setHeader(HttpHeaders.RETRY_AFTER, Long.toString(retryAfter));
				response.setContentType(MediaType.TEXT_PLAIN_VALUE);
				response.setCharacterEncoding(StandardCharsets.UTF_8.name());
				response.getWriter().write("Too many failed broker callback attempts. Please try again later.");
				return;
			}
		}
		recordFailure(realm, provider, providerAlias, reason, request);
		redirectToLoginError(realm, request, response, errorParam);
	}

	private void recordFailure(
			Realm realm,
			IdentityProvider provider,
			String providerAlias,
			String reason,
			HttpServletRequest request
	) {
		this.auditLogService.record(
				realm.id(),
				null,
				null,
				AuditAction.FEDERATED_LOGIN_FAILURE,
				"IDENTITY_PROVIDER",
				provider != null ? provider.id().toString() : providerAlias,
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				"provider=" + providerAlias + ", reason=" + reason
		);
		if (this.securityEventRecorder != null) {
			this.securityEventRecorder.recordEvent(
					realm.id(),
					SecurityEventType.LOGIN_FAILURE,
					ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService),
					providerAlias
			);
		}
	}

	private static void redirectToLoginError(
			Realm realm,
			HttpServletRequest request,
			HttpServletResponse response
	) throws IOException {
		redirectToLoginError(realm, request, response, null);
	}

	private static void redirectToLoginError(
			Realm realm,
			HttpServletRequest request,
			HttpServletResponse response,
			String errorParam
	) throws IOException {
		String query = (errorParam != null && !errorParam.isBlank())
				? "error=" + errorParam
				: "error";
		response.sendRedirect(request.getContextPath() + "/realms/" + realm.name() + "/login?" + query);
	}

	private static String sanitizeAlias(String raw) {
		if (raw == null || raw.isBlank()) {
			return "unknown";
		}
		String trimmed = raw.trim();
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < Math.min(trimmed.length(), 32); i++) {
			char c = trimmed.charAt(i);
			if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				sb.append(c);
			}
		}
		return sb.isEmpty() ? "unknown" : sb.toString();
	}

}
