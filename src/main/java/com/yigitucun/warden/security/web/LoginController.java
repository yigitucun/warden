package com.yigitucun.warden.security.web;

import java.util.List;

import com.yigitucun.warden.attackprotection.application.AltchaService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.attackprotection.web.ClientIpResolver;
import com.yigitucun.warden.attackprotection.web.ClientKeyResolver;
import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.EffectiveClientConnections;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.forwardauth.web.ForwardAuthController;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService.ResolvedOrganizationAuthContext;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.AccessMode;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.infrastructure.WardenCspHeaderWriter;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class LoginController {

	private final ClientConnectionService clientConnectionService;
	private final RealmForwardAuthService realmForwardAuthService;
	private final AttackProtectionSettingsService attackProtectionSettingsService;
	private final AttackProtectionPolicyService attackProtectionPolicyService;
	private final AltchaService altchaService;
	private final @Nullable OrganizationAuthContextService organizationAuthContextService;
	private final @Nullable OrganizationLookup organizationLookup;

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
				null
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
			@Nullable OrganizationLookup organizationLookup
	) {
		this.clientConnectionService = clientConnectionService;
		this.realmForwardAuthService = realmForwardAuthService;
		this.attackProtectionSettingsService = attackProtectionSettingsService;
		this.attackProtectionPolicyService = attackProtectionPolicyService;
		this.altchaService = altchaService;
		this.organizationAuthContextService = organizationAuthContextService;
		this.organizationLookup = organizationLookup;
	}

	@GetMapping("/realms/{realm}/login")
	public String login(
			@RequestParam(name = "error", required = false) String error,
			@RequestParam(name = "logout", required = false) String logout,
			@RequestParam(name = "registered", required = false) String registered,
			@RequestParam(name = "reset", required = false) String reset,
			@RequestParam(name = ForwardAuthController.REDIRECT_PARAM, required = false) String redirectUrl,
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
				&& orgContext.client().loginExperience() != ClientLoginExperience.INDIVIDUALS;
		boolean allowClearOrganization = activeOrganization != null
				&& (orgContext.client() == null
						|| orgContext.client().loginExperience() == ClientLoginExperience.BOTH);
		String orgBrandingCssUrl = (activeOrganization != null
				&& ((activeOrganization.primaryColor() != null && !activeOrganization.primaryColor().isBlank())
						|| (activeOrganization.pageBackgroundColor() != null
								&& !activeOrganization.pageBackgroundColor().isBlank())))
				? "/realms/" + realm.name() + "/organizations/" + activeOrganization.publicId() + "/branding.css"
				: null;

		RealmAttackProtection attackSettings = this.attackProtectionSettingsService.getOrDefaults(realm.id());
		boolean botRequired = passwordEnabled && this.attackProtectionPolicyService.isTurnstileRequired(
				realm.id(), TurnstileFlow.LOGIN, ClientIpResolver.resolve(request), null);
		BotDetectionProvider botProvider = botRequired ? attackSettings.botProvider() : null;
		request.setAttribute(WardenCspHeaderWriter.BOT_PROVIDER_ATTRIBUTE, botProvider);
		request.setAttribute(WardenCspHeaderWriter.TURNSTILE_REQUIRED_ATTRIBUTE, botProvider == BotDetectionProvider.TURNSTILE);
		String altchaChallengeJson = (botProvider == BotDetectionProvider.ALTCHA)
				? this.altchaService.serializeChallengeJson(this.altchaService.generateChallenge(realm.id(), TurnstileFlow.LOGIN, attackSettings))
				: null;

		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("csrfHeaderName", csrfToken.getHeaderName());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		model.addAttribute("hasError", error != null || orgAccessDenied);
		model.addAttribute("emailUnverifiedError", "email_unverified".equals(error));
		model.addAttribute("botCheckError", "bot_check".equals(error));
		model.addAttribute("connectionDisabledError", "connection_disabled".equals(error));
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
		model.addAttribute("passwordlessEmailEnabled", realm.isPasswordlessEmailEnabled());
		model.addAttribute("passwordlessEmailOtpEnabled", realm.passwordlessEmailOtpEnabled());
		model.addAttribute("passwordlessMagicLinkEnabled", realm.passwordlessMagicLinkEnabled());
		model.addAttribute("emailVerificationCodeEnabled", realm.emailVerificationCodeEnabled());
		model.addAttribute("identityProviders", connections.allowedIdentityProviders());
		model.addAttribute("forwardAuthRedirect", validatedRedirect);
		model.addAttribute("turnstileRequired", botRequired);
		model.addAttribute("turnstileSiteKey", botRequired ? attackSettings.turnstileSiteKey() : null);
		model.addAttribute("turnstileAction", TurnstileFlow.LOGIN.actionName());
		model.addAttribute("botProvider", botProvider);
		model.addAttribute("altchaChallengeJson", altchaChallengeJson);
		if (!model.containsAttribute("breachedPasswordWarning")) {
			model.addAttribute("breachedPasswordWarning", null);
		}
		return "pages/login";
	}

}
