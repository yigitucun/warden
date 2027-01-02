package com.yigitucun.warden.security.web;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.application.AltchaService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.web.ClientIpResolver;
import com.yigitucun.warden.attackprotection.application.ClientKeyResolver;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.EffectiveClientConnections;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.forwardauth.application.ForwardAuthIdentityService;
import com.yigitucun.warden.organization.application.DiscoveredIdentityProvider;
import com.yigitucun.warden.organization.application.HomeRealmDiscoveryResult;
import com.yigitucun.warden.organization.application.HomeRealmDiscoveryService;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService.ResolvedOrganizationAuthContext;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.AccessMode;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.PendingHomeRealmLogin;
import com.yigitucun.warden.web.SecurityHeaderConstants;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class LoginController {

	private static final String SAVED_REQUEST_ATTRIBUTE = "SPRING_SECURITY_SAVED_REQUEST";
	private static final String REALMS_PREFIX = "/realms/";
	private static final String AUTHORIZE_SUFFIX = "/oauth2/authorize";
	private static final String LOGIN_HINT_PARAM = "login_hint";

	private final ClientConnectionService clientConnectionService;
	private final RealmForwardAuthService realmForwardAuthService;
	private final AttackProtectionSettingsService attackProtectionSettingsService;
	private final AttackProtectionPolicyService attackProtectionPolicyService;
	private final AltchaService altchaService;
	private final @Nullable OrganizationAuthContextService organizationAuthContextService;
	private final @Nullable OrganizationLookup organizationLookup;
	private final @Nullable HomeRealmDiscoveryService homeRealmDiscoveryService;
	private final @Nullable AuditLogService auditLogService;
	private final Clock clock;

	public LoginController(
			ClientConnectionService clientConnectionService,
			RealmForwardAuthService realmForwardAuthService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			AltchaService altchaService
	) {
		this(
				clientConnectionService,
				realmForwardAuthService,
				attackProtectionSettingsService,
				attackProtectionPolicyService,
				altchaService,
				null,
				null,
				null,
				null,
				Clock.systemUTC()
		);
	}

	public LoginController(
			ClientConnectionService clientConnectionService,
			RealmForwardAuthService realmForwardAuthService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			AltchaService altchaService,
			@Nullable OrganizationAuthContextService organizationAuthContextService,
			@Nullable OrganizationLookup organizationLookup
	) {
		this(
				clientConnectionService,
				realmForwardAuthService,
				attackProtectionSettingsService,
				attackProtectionPolicyService,
				altchaService,
				organizationAuthContextService,
				organizationLookup,
				null,
				null,
				Clock.systemUTC()
		);
	}

	@Autowired
	public LoginController(
			ClientConnectionService clientConnectionService,
			RealmForwardAuthService realmForwardAuthService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			AltchaService altchaService,
			@Nullable OrganizationAuthContextService organizationAuthContextService,
			@Nullable OrganizationLookup organizationLookup,
			@Nullable HomeRealmDiscoveryService homeRealmDiscoveryService,
			@Nullable AuditLogService auditLogService
	) {
		this(
				clientConnectionService,
				realmForwardAuthService,
				attackProtectionSettingsService,
				attackProtectionPolicyService,
				altchaService,
				organizationAuthContextService,
				organizationLookup,
				homeRealmDiscoveryService,
				auditLogService,
				Clock.systemUTC()
		);
	}

	LoginController(
			ClientConnectionService clientConnectionService,
			RealmForwardAuthService realmForwardAuthService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			AltchaService altchaService,
			@Nullable OrganizationAuthContextService organizationAuthContextService,
			@Nullable OrganizationLookup organizationLookup,
			@Nullable HomeRealmDiscoveryService homeRealmDiscoveryService,
			@Nullable AuditLogService auditLogService,
			Clock clock
	) {
		this.clientConnectionService = clientConnectionService;
		this.realmForwardAuthService = realmForwardAuthService;
		this.attackProtectionSettingsService = attackProtectionSettingsService;
		this.attackProtectionPolicyService = attackProtectionPolicyService;
		this.altchaService = altchaService;
		this.organizationAuthContextService = organizationAuthContextService;
		this.organizationLookup = organizationLookup;
		this.homeRealmDiscoveryService = homeRealmDiscoveryService;
		this.auditLogService = auditLogService;
		this.clock = clock != null ? clock : Clock.systemUTC();
	}

	@GetMapping("/realms/{realm}/login")
	public String login(
			@RequestParam(name = "error", required = false) String error,
			@RequestParam(name = "logout", required = false) String logout,
			@RequestParam(name = "registered", required = false) String registered,
			@RequestParam(name = "reset", required = false) String reset,
			@RequestParam(name = ForwardAuthIdentityService.REDIRECT_PARAM, required = false) String redirectUrl,
			CsrfToken csrfToken,
			HttpServletRequest request,
			Model model
	) {
		Realm realm = RealmContext.current();
		String validatedRedirect = this.realmForwardAuthService.validateReturnUrlForRealm(realm.id(), redirectUrl);
		String pendingClientId = ClientKeyResolver.resolvePendingOAuth2ClientId(request, realm.name());

		ResolvedOrganizationAuthContext orgContext = this.organizationAuthContextService != null
				? this.organizationAuthContextService.resolveForClient(realm, request, pendingClientId)
				: null;

		if (orgContext != null && orgContext.requiresDiscovery()) {
			if ("organization".equals(error) || "organization_access_denied".equals(error)) {
				return "redirect:/realms/" + realm.name() + "/login/organization?error=organization";
			}
			if (error == null && logout == null) {
				return "redirect:/realms/" + realm.name() + "/login/organization";
			}
		}

		boolean orgAccessDenied = orgContext != null && orgContext.isDenied();
		Organization activeOrganization = (orgContext != null && orgContext.isActive())
				? orgContext.organization()
				: null;

		if (realm.homeRealmDiscoveryEnabled()
				&& this.homeRealmDiscoveryService != null
				&& !orgAccessDenied
				&& !(activeOrganization != null && orgContext.explicitParameter())) {
			return renderHomeRealmDiscoveryFlow(
					realm,
					pendingClientId,
					orgContext,
					activeOrganization,
					error,
					logout,
					registered,
					reset,
					validatedRedirect,
					csrfToken,
					request,
					model
			);
		}

		return renderClassicLogin(
				realm,
				pendingClientId,
				orgContext,
				orgAccessDenied,
				activeOrganization,
				error,
				logout,
				registered,
				reset,
				validatedRedirect,
				csrfToken,
				request,
				model
		);
	}

	@PostMapping("/realms/{realm}/login/discover")
	public String discover(
			@RequestParam(name = "identifier", required = false) String rawIdentifier,
			@RequestParam(name = ForwardAuthIdentityService.REDIRECT_PARAM, required = false) String redirectUrl,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		Realm realm = RealmContext.current();
		String validatedRedirect = this.realmForwardAuthService.validateReturnUrlForRealm(realm.id(), redirectUrl);
		if (!realm.homeRealmDiscoveryEnabled() || this.homeRealmDiscoveryService == null) {
			return redirectToLogin(realm.name(), validatedRedirect);
		}

		String pendingClientId = ClientKeyResolver.resolvePendingOAuth2ClientId(request, realm.name());
		String sanitized = HomeRealmDiscoveryService.sanitizeIdentifier(rawIdentifier);
		if (sanitized == null) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			ResolvedOrganizationAuthContext orgContext = this.organizationAuthContextService != null
					? this.organizationAuthContextService.resolveForClient(realm, request, pendingClientId)
					: null;
			EffectiveClientConnections connections =
					this.clientConnectionService.resolveEffectivePolicy(realm, pendingClientId);
			populateIdentifierStepModel(
					model,
					realm,
					connections,
					orgContext,
					csrfToken,
					"",
					null,
					true,
					null,
					null,
					null,
					validatedRedirect
			);
			return "pages/login_identifier";
		}

		HomeRealmDiscoveryResult result =
				this.homeRealmDiscoveryService.discover(realm, sanitized, pendingClientId);
		Instant now = Instant.now(this.clock);

		if (result.outcome() == HomeRealmDiscoveryResult.Outcome.DIRECT_SSO_REDIRECT) {
			DiscoveredIdentityProvider provider = result.singleRedirectProvider();
			String brokerPath = result.internalBrokerLoginPath(realm.name());
			Organization org = result.organization();
			String expectedPrefix = "/realms/" + realm.name() + "/broker/";
			if (provider != null
					&& org != null
					&& brokerPath != null
					&& brokerPath.startsWith(expectedPrefix)
					&& brokerPath.endsWith("/login")) {
				applyPendingOrgContextIfNeeded(request, realm.id(), pendingClientId, org, result.applyOrganizationContext());
				PendingHomeRealmLogin state = new PendingHomeRealmLogin(
						realm.id(),
						pendingClientId,
						result.normalizedIdentifier(),
						result.loginHint(),
						PendingHomeRealmLogin.Step.DIRECT_SSO,
						org.id(),
						result.applyOrganizationContext(),
						validatedRedirect,
						now
				);
				request.getSession(true).setAttribute(PendingHomeRealmLogin.SESSION_ATTRIBUTE, state);
				recordDiscoveryRoutedAudit(realm.id(), org, result.matchedDomain(), provider, request);
				return "redirect:" + brokerPath;
			}
		}

		if (result.outcome() == HomeRealmDiscoveryResult.Outcome.ORGANIZATION_CHOOSER
				&& result.organization() != null) {
			Organization org = result.organization();
			applyPendingOrgContextIfNeeded(request, realm.id(), pendingClientId, org, result.applyOrganizationContext());
			PendingHomeRealmLogin state = new PendingHomeRealmLogin(
					realm.id(),
					pendingClientId,
					result.normalizedIdentifier(),
					result.loginHint(),
					PendingHomeRealmLogin.Step.ORGANIZATION_CHOOSER,
					org.id(),
					result.applyOrganizationContext(),
					validatedRedirect,
					now
			);
			request.getSession(true).setAttribute(PendingHomeRealmLogin.SESSION_ATTRIBUTE, state);
			return redirectToLogin(realm.name(), validatedRedirect);
		}

		// LOCAL_CREDENTIALS (anti-enumeration fallback for unknown emails, unverified domains, plain usernames)
		clearHrdAppliedOrgContextIfPresent(request);
		PendingHomeRealmLogin state = new PendingHomeRealmLogin(
				realm.id(),
				pendingClientId,
				result.normalizedIdentifier(),
				result.loginHint(),
				PendingHomeRealmLogin.Step.LOCAL_CREDENTIALS,
				null,
				false,
				validatedRedirect,
				now
		);
		request.getSession(true).setAttribute(PendingHomeRealmLogin.SESSION_ATTRIBUTE, state);
		return redirectToLogin(realm.name(), validatedRedirect);
	}

	@PostMapping("/realms/{realm}/login/discover/reset")
	public String resetDiscovery(
			@RequestParam(name = ForwardAuthIdentityService.REDIRECT_PARAM, required = false) String redirectUrl,
			HttpServletRequest request
	) {
		Realm realm = RealmContext.current();
		String validatedRedirect = this.realmForwardAuthService.validateReturnUrlForRealm(realm.id(), redirectUrl);
		PendingHomeRealmLogin existing = clearPendingHomeRealmLogin(request);
		if (validatedRedirect == null && existing != null && existing.forwardAuthRedirect() != null) {
			validatedRedirect = this.realmForwardAuthService.validateReturnUrlForRealm(
					realm.id(), existing.forwardAuthRedirect());
		}
		return redirectToLogin(realm.name(), validatedRedirect);
	}

	private String renderHomeRealmDiscoveryFlow(
			Realm realm,
			@Nullable String pendingClientId,
			@Nullable ResolvedOrganizationAuthContext orgContext,
			@Nullable Organization activeOrganization,
			@Nullable String error,
			@Nullable String logout,
			@Nullable String registered,
			@Nullable String reset,
			@Nullable String validatedRedirect,
			CsrfToken csrfToken,
			HttpServletRequest request,
			Model model
	) {
		if (logout != null || registered != null || reset != null) {
			clearPendingHomeRealmLogin(request);
		}

		PendingHomeRealmLogin pending = getValidPendingHomeRealmLogin(request, realm.id(), pendingClientId);
		if (pending != null && pending.step() == PendingHomeRealmLogin.Step.DIRECT_SSO) {
			// User returned to /login after direct SSO redirect (e.g. IdP error or back navigation).
			// Clear DIRECT_SSO state and render Step 1 with identifier pre-filled to avoid redirect loops.
			clearPendingHomeRealmLogin(request);
			EffectiveClientConnections connections =
					this.clientConnectionService.resolveEffectivePolicy(realm, pendingClientId);
			String effectiveRedirect = validatedRedirect != null
					? validatedRedirect
					: this.realmForwardAuthService.validateReturnUrlForRealm(realm.id(), pending.forwardAuthRedirect());
			populateIdentifierStepModel(
					model,
					realm,
					connections,
					orgContext,
					csrfToken,
					pending.identifier(),
					error,
					false,
					logout,
					registered,
					reset,
					effectiveRedirect
			);
			return "pages/login_identifier";
		}

		if (pending == null) {
			// If an organization was already explicitly selected via /login/organization, keep classic org login.
			if (activeOrganization != null) {
				return renderClassicLogin(
						realm,
						pendingClientId,
						orgContext,
						false,
						activeOrganization,
						error,
						logout,
						registered,
						reset,
						validatedRedirect,
						csrfToken,
						request,
						model
				);
			}
			EffectiveClientConnections connections =
					this.clientConnectionService.resolveEffectivePolicy(realm, pendingClientId);
			String prefilledHint = extractSavedRequestLoginHint(request, realm.name());
			populateIdentifierStepModel(
					model,
					realm,
					connections,
					orgContext,
					csrfToken,
					prefilledHint != null ? prefilledHint : "",
					error,
					false,
					logout,
					registered,
					reset,
					validatedRedirect
			);
			return "pages/login_identifier";
		}

		String effectiveRedirect = validatedRedirect != null
				? validatedRedirect
				: this.realmForwardAuthService.validateReturnUrlForRealm(realm.id(), pending.forwardAuthRedirect());

		if (pending.step() == PendingHomeRealmLogin.Step.ORGANIZATION_CHOOSER
				&& pending.organizationId() != null) {
			Optional<HomeRealmDiscoveryResult> chooserOpt =
					this.homeRealmDiscoveryService.resolveChooserForOrganization(
							realm,
							pending.organizationId(),
							pending.identifier(),
							pending.loginHint(),
							pendingClientId
					);
			if (chooserOpt.isPresent()) {
				HomeRealmDiscoveryResult chooser = chooserOpt.get();
				Organization org = chooser.organization();
				applyPendingOrgContextIfNeeded(
						request, realm.id(), pendingClientId, org, chooser.applyOrganizationContext());
				populateCredentialsStepModel(
						model,
						realm,
						request,
						csrfToken,
						pending.identifier(),
						true,
						org,
						chooser.ssoProviders(),
						List.of(),
						chooser.localPasswordAllowed(),
						chooser.localPasskeyAllowed(),
						false,
						!chooser.localPasswordAllowed() && !chooser.localPasskeyAllowed() && chooser.ssoProviders().isEmpty(),
						error,
						effectiveRedirect
				);
				return "pages/login_credentials";
			}
			// Organization or SSO providers were removed/disabled since Step 1; clear org state and fall back cleanly.
			clearHrdAppliedOrgContextIfPresent(request);
		}

		// Step 2B: Standard local credential step (with identifier retained across validation/auth errors).
		EffectiveClientConnections connections =
				this.clientConnectionService.resolveEffectivePolicy(realm, pendingClientId);
		populateCredentialsStepModel(
				model,
				realm,
				request,
				csrfToken,
				pending.identifier(),
				false,
				null,
				List.of(),
				connections.allowedIdentityProviders(),
				connections.passwordAllowed(),
				connections.passkeyAllowed(),
				connections.passwordAllowed() && realm.isPasswordlessEmailEnabled(),
				!connections.hasAnyAllowedConnection(),
				error,
				effectiveRedirect
		);
		return "pages/login_credentials";
	}

	private String renderClassicLogin(
			Realm realm,
			@Nullable String pendingClientId,
			@Nullable ResolvedOrganizationAuthContext orgContext,
			boolean orgAccessDenied,
			@Nullable Organization activeOrganization,
			@Nullable String error,
			@Nullable String logout,
			@Nullable String registered,
			@Nullable String reset,
			@Nullable String validatedRedirect,
			CsrfToken csrfToken,
			HttpServletRequest request,
			Model model
	) {
		EffectiveClientConnections connections =
				this.clientConnectionService.resolveEffectivePolicy(realm, pendingClientId);
		if (orgAccessDenied) {
			connections = new EffectiveClientConnections(
					connections.registeredClientId(),
					connections.clientId(),
					false,
					false,
					List.of()
			);
		}
		else if (activeOrganization != null && this.organizationLookup != null) {
			connections = this.organizationLookup.intersectOrganizationConnections(
					realm, activeOrganization.id(), connections);
		}

		boolean passwordEnabled = connections.passwordAllowed();
		boolean passkeysEnabled = connections.passkeyAllowed();
		boolean noConnectionsAvailable = !connections.hasAnyAllowedConnection();
		boolean showOrgDiscoveryLink = orgContext != null
				&& orgContext.client() != null
				&& (orgContext.client().loginExperience() == ClientLoginExperience.BUSINESS_USERS
						|| (orgContext.client().loginExperience() == ClientLoginExperience.BOTH
								&& orgContext.client().showOrgPrompt()));
		boolean allowClearOrganization = activeOrganization != null
				&& (orgContext.client() == null
						|| orgContext.client().loginExperience() == ClientLoginExperience.BOTH);
		String orgBrandingCssUrl = buildOrgBrandingCssUrl(realm.name(), activeOrganization);

		configureBotProtection(model, realm, request, passwordEnabled);

		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfHeaderName", csrfToken.getHeaderName());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("hasError", error != null || orgAccessDenied);
		model.addAttribute("emailUnverifiedError", "email_unverified".equals(error));
		model.addAttribute("botCheckError", "bot_check".equals(error));
		model.addAttribute("connectionDisabledError", "connection_disabled".equals(error));
		model.addAttribute("mfaDistinctFactorError", "mfa_distinct_factor".equals(error));
		model.addAttribute("organizationAccessDeniedError",
				orgAccessDenied || "organization".equals(error) || "organization_access_denied".equals(error));
		model.addAttribute("activeOrganization", activeOrganization);
		model.addAttribute("orgBrandingCssUrl", orgBrandingCssUrl);
		model.addAttribute("orgDisplayName", activeOrganization != null ? activeOrganization.displayName() : null);
		model.addAttribute("orgLogoUrl", activeOrganization != null ? activeOrganization.logoUrl() : null);
		model.addAttribute("showOrgDiscoveryLink", showOrgDiscoveryLink);
		model.addAttribute("allowClearOrganization", allowClearOrganization);
		model.addAttribute("loggedOut", logout != null);
		model.addAttribute("registered", registered != null);
		model.addAttribute("registeredVerifyRequired", "verify".equals(registered));
		model.addAttribute("passwordReset", reset != null);
		model.addAttribute("passwordEnabled", passwordEnabled);
		model.addAttribute("noConnectionsAvailable", noConnectionsAvailable);
		model.addAttribute("registrationEnabled",
				activeOrganization == null && passwordEnabled && realm.accessMode() == AccessMode.OPEN);
		model.addAttribute("waitlistEnabled",
				activeOrganization == null && passwordEnabled && realm.accessMode() == AccessMode.WAITLIST);
		model.addAttribute("passwordResetEnabled", passwordEnabled && realm.passwordResetEnabled());
		model.addAttribute("passkeysEnabled", passkeysEnabled);
		model.addAttribute("passwordlessEmailEnabled", passwordEnabled && realm.isPasswordlessEmailEnabled());
		model.addAttribute("passwordlessEmailOtpEnabled", passwordEnabled && realm.passwordlessEmailOtpEnabled());
		model.addAttribute("passwordlessMagicLinkEnabled", passwordEnabled && realm.passwordlessMagicLinkEnabled());
		model.addAttribute("emailVerificationCodeEnabled", realm.emailVerificationCodeEnabled());
		model.addAttribute("identityProviders", connections.allowedIdentityProviders());
		model.addAttribute("forwardAuthRedirect", validatedRedirect);
		if (!model.containsAttribute("breachedPasswordWarning")) {
			model.addAttribute("breachedPasswordWarning", null);
		}
		return "pages/login";
	}

	private void populateIdentifierStepModel(
			Model model,
			Realm realm,
			EffectiveClientConnections connections,
			@Nullable ResolvedOrganizationAuthContext orgContext,
			CsrfToken csrfToken,
			String identifier,
			@Nullable String error,
			boolean identifierRequiredError,
			@Nullable String logout,
			@Nullable String registered,
			@Nullable String reset,
			@Nullable String forwardAuthRedirect
	) {
		boolean passwordEnabled = connections.passwordAllowed();
		boolean showOrgDiscoveryLink = orgContext != null
				&& orgContext.client() != null
				&& (orgContext.client().loginExperience() == ClientLoginExperience.BUSINESS_USERS
						|| (orgContext.client().loginExperience() == ClientLoginExperience.BOTH
								&& orgContext.client().showOrgPrompt()));

		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfHeaderName", csrfToken.getHeaderName());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("identifier", identifier);
		model.addAttribute("hasError", error != null || identifierRequiredError);
		model.addAttribute("identifierRequiredError", identifierRequiredError);
		model.addAttribute("emailUnverifiedError", "email_unverified".equals(error));
		model.addAttribute("botCheckError", "bot_check".equals(error));
		model.addAttribute("connectionDisabledError", "connection_disabled".equals(error));
		model.addAttribute("mfaDistinctFactorError", "mfa_distinct_factor".equals(error));
		model.addAttribute("organizationAccessDeniedError",
				"organization".equals(error) || "organization_access_denied".equals(error));
		model.addAttribute("loggedOut", logout != null);
		model.addAttribute("registered", registered != null);
		model.addAttribute("registeredVerifyRequired", "verify".equals(registered));
		model.addAttribute("passwordReset", reset != null);
		model.addAttribute("emailVerificationCodeEnabled", realm.emailVerificationCodeEnabled());
		model.addAttribute("passkeysEnabled", connections.passkeyAllowed());
		model.addAttribute("showOrgDiscoveryLink", showOrgDiscoveryLink);
		model.addAttribute("registrationEnabled", passwordEnabled && realm.accessMode() == AccessMode.OPEN);
		model.addAttribute("waitlistEnabled", passwordEnabled && realm.accessMode() == AccessMode.WAITLIST);
		model.addAttribute("forwardAuthRedirect", forwardAuthRedirect);
		if (!model.containsAttribute("breachedPasswordWarning")) {
			model.addAttribute("breachedPasswordWarning", null);
		}
	}

	private void populateCredentialsStepModel(
			Model model,
			Realm realm,
			HttpServletRequest request,
			CsrfToken csrfToken,
			String identifier,
			boolean orgChooser,
			@Nullable Organization activeOrganization,
			List<DiscoveredIdentityProvider> discoveredProviders,
			List<?> realmIdentityProviders,
			boolean passwordEnabled,
			boolean passkeysEnabled,
			boolean passwordlessEmailEnabled,
			boolean noConnectionsAvailable,
			@Nullable String error,
			@Nullable String forwardAuthRedirect
	) {
		configureBotProtection(model, realm, request, passwordEnabled);

		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfHeaderName", csrfToken.getHeaderName());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("identifier", identifier);
		model.addAttribute("orgChooser", orgChooser);
		model.addAttribute("activeOrganization", activeOrganization);
		model.addAttribute("orgBrandingCssUrl", buildOrgBrandingCssUrl(realm.name(), activeOrganization));
		model.addAttribute("orgDisplayName", activeOrganization != null ? activeOrganization.displayName() : null);
		model.addAttribute("orgLogoUrl", activeOrganization != null ? activeOrganization.logoUrl() : null);
		model.addAttribute("discoveredProviders", discoveredProviders);
		model.addAttribute("identityProviders", realmIdentityProviders);
		model.addAttribute("passwordEnabled", passwordEnabled);
		model.addAttribute("passkeysEnabled", passkeysEnabled);
		model.addAttribute("passwordlessEmailEnabled", passwordlessEmailEnabled);
		model.addAttribute("passwordResetEnabled", passwordEnabled && realm.passwordResetEnabled());
		model.addAttribute("noConnectionsAvailable", noConnectionsAvailable);
		model.addAttribute("hasError", error != null);
		model.addAttribute("emailUnverifiedError", "email_unverified".equals(error));
		model.addAttribute("botCheckError", "bot_check".equals(error));
		model.addAttribute("connectionDisabledError", "connection_disabled".equals(error));
		model.addAttribute("mfaDistinctFactorError", "mfa_distinct_factor".equals(error));
		model.addAttribute("organizationAccessDeniedError",
				"organization".equals(error) || "organization_access_denied".equals(error));
		model.addAttribute("forwardAuthRedirect", forwardAuthRedirect);
		if (!model.containsAttribute("breachedPasswordWarning")) {
			model.addAttribute("breachedPasswordWarning", null);
		}
	}

	private void configureBotProtection(
			Model model,
			Realm realm,
			HttpServletRequest request,
			boolean passwordEnabled
	) {
		RealmAttackProtection attackSettings = this.attackProtectionSettingsService.getOrDefaults(realm.id());
		boolean botRequired = passwordEnabled && this.attackProtectionPolicyService.isTurnstileRequired(
				realm.id(), TurnstileFlow.LOGIN, ClientIpResolver.resolve(request), null);
		BotDetectionProvider botProvider = botRequired ? attackSettings.botProvider() : null;
		request.setAttribute(SecurityHeaderConstants.BOT_PROVIDER_ATTRIBUTE, botProvider);
		request.setAttribute(SecurityHeaderConstants.TURNSTILE_REQUIRED_ATTRIBUTE, botProvider == BotDetectionProvider.TURNSTILE);
		String altchaChallengeJson = (botProvider == BotDetectionProvider.ALTCHA)
				? this.altchaService.serializeChallengeJson(
						this.altchaService.generateChallenge(realm.id(), TurnstileFlow.LOGIN, attackSettings))
				: null;

		model.addAttribute("turnstileRequired", botRequired);
		model.addAttribute("turnstileSiteKey", botRequired ? attackSettings.turnstileSiteKey() : null);
		model.addAttribute("turnstileAction", TurnstileFlow.LOGIN.actionName());
		model.addAttribute("botProvider", botProvider);
		model.addAttribute("altchaChallengeJson", altchaChallengeJson);
	}

	private void applyPendingOrgContextIfNeeded(
			HttpServletRequest request,
			UUID realmId,
			@Nullable String pendingClientId,
			Organization organization,
			boolean applyOrganizationContext
	) {
		if (this.organizationAuthContextService == null) {
			return;
		}
		if (applyOrganizationContext) {
			this.organizationAuthContextService.setPendingContext(request, realmId, pendingClientId, organization);
		}
		else {
			clearHrdAppliedOrgContextIfPresent(request);
		}
	}

	private @Nullable PendingHomeRealmLogin getValidPendingHomeRealmLogin(
			HttpServletRequest request,
			UUID realmId,
			@Nullable String pendingClientId
	) {
		HttpSession session = request.getSession(false);
		if (session == null) {
			return null;
		}
		Object attr = session.getAttribute(PendingHomeRealmLogin.SESSION_ATTRIBUTE);
		if (!(attr instanceof PendingHomeRealmLogin pending)) {
			return null;
		}
		if (pending.isExpired(Instant.now(this.clock)) || !pending.matches(realmId, pendingClientId)) {
			session.removeAttribute(PendingHomeRealmLogin.SESSION_ATTRIBUTE);
			if (pending.appliedOrganizationContext() && this.organizationAuthContextService != null) {
				this.organizationAuthContextService.clearPendingContext(request);
			}
			return null;
		}
		return pending;
	}

	private @Nullable PendingHomeRealmLogin clearPendingHomeRealmLogin(HttpServletRequest request) {
		HttpSession session = request.getSession(false);
		if (session == null) {
			return null;
		}
		Object attr = session.getAttribute(PendingHomeRealmLogin.SESSION_ATTRIBUTE);
		session.removeAttribute(PendingHomeRealmLogin.SESSION_ATTRIBUTE);
		if (attr instanceof PendingHomeRealmLogin pending) {
			if (pending.appliedOrganizationContext() && this.organizationAuthContextService != null) {
				this.organizationAuthContextService.clearPendingContext(request);
			}
			return pending;
		}
		return null;
	}

	private void clearHrdAppliedOrgContextIfPresent(HttpServletRequest request) {
		if (this.organizationAuthContextService == null) {
			return;
		}
		HttpSession session = request.getSession(false);
		if (session == null) {
			return;
		}
		Object attr = session.getAttribute(PendingHomeRealmLogin.SESSION_ATTRIBUTE);
		if (attr instanceof PendingHomeRealmLogin pending && pending.appliedOrganizationContext()) {
			this.organizationAuthContextService.clearPendingContext(request);
		}
	}

	private void recordDiscoveryRoutedAudit(
			UUID realmId,
			Organization org,
			@Nullable String matchedDomain,
			DiscoveredIdentityProvider provider,
			HttpServletRequest request
	) {
		if (this.auditLogService == null) {
			return;
		}
		StringBuilder details = new StringBuilder();
		details.append("org=").append(org.publicId());
		if (matchedDomain != null && !matchedDomain.isBlank()) {
			details.append(", domain=").append(matchedDomain);
		}
		details.append(", provider=").append(provider.alias());
		details.append(", mode=direct");
		this.auditLogService.record(
				realmId,
				null,
				null,
				AuditAction.HOME_REALM_DISCOVERY_ROUTED,
				"ORGANIZATION",
				org.publicId(),
				request.getRemoteAddr(),
				request.getHeader("User-Agent"),
				details.toString()
		);
	}

	private static @Nullable String buildOrgBrandingCssUrl(String realmName, @Nullable Organization org) {
		if (org == null) {
			return null;
		}
		boolean hasColors = (org.primaryColor() != null && !org.primaryColor().isBlank())
				|| (org.pageBackgroundColor() != null && !org.pageBackgroundColor().isBlank());
		return hasColors
				? "/realms/" + realmName + "/organizations/" + org.publicId() + "/branding.css"
				: null;
	}

	private static String redirectToLogin(String realmName, @Nullable String validatedRedirect) {
		String base = "redirect:/realms/" + realmName + "/login";
		if (validatedRedirect != null && !validatedRedirect.isBlank()) {
			return base + "?" + ForwardAuthIdentityService.REDIRECT_PARAM + "="
					+ URLEncoder.encode(validatedRedirect, StandardCharsets.UTF_8);
		}
		return base;
	}

	private static @Nullable String extractSavedRequestLoginHint(HttpServletRequest request, String realmName) {
		if (request == null || realmName == null || realmName.isBlank()) {
			return null;
		}
		HttpSession session = request.getSession(false);
		if (session == null) {
			return null;
		}
		Object attr = session.getAttribute(SAVED_REQUEST_ATTRIBUTE);
		if (!(attr instanceof SavedRequest savedRequest)) {
			return null;
		}
		String redirectUrl = savedRequest.getRedirectUrl();
		if (redirectUrl == null || redirectUrl.isBlank()) {
			return null;
		}
		String path;
		try {
			path = URI.create(redirectUrl).getRawPath();
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
		if (path == null || path.isBlank()) {
			return null;
		}
		String contextPath = request.getContextPath();
		if (contextPath != null && !contextPath.isEmpty() && path.startsWith(contextPath)) {
			path = path.substring(contextPath.length());
		}
		String normalizedPath = ClientKeyResolver.normalizePathForMatching(path);
		if (!normalizedPath.startsWith(REALMS_PREFIX) || !normalizedPath.endsWith(AUTHORIZE_SUFFIX)) {
			return null;
		}
		String realmSegment = normalizedPath.substring(
				REALMS_PREFIX.length(), normalizedPath.length() - AUTHORIZE_SUFFIX.length());
		if (realmSegment.isEmpty() || realmSegment.indexOf('/') >= 0
				|| !realmSegment.equalsIgnoreCase(realmName.trim())) {
			return null;
		}
		String[] values = savedRequest.getParameterValues(LOGIN_HINT_PARAM);
		if (values == null || values.length == 0) {
			return null;
		}
		return HomeRealmDiscoveryService.sanitizeIdentifier(values[0]);
	}

}
