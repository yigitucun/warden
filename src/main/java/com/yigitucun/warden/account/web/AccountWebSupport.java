package com.yigitucun.warden.account.web;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.domain.MfaFactorType;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.application.AdminAccessService;
import com.yigitucun.warden.web.SafeRedirectValidator;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Component;
import org.springframework.ui.Model;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.server.ResponseStatusException;

@Component
class AccountWebSupport {

	static final String HX_REQUEST_HEADER = "HX-Request";
	private static final String ADMIN_ACTIVE_REALM_SESSION_ATTRIBUTE = "WARDEN_ADMIN_ACTIVE_REALM";

	private final RealmService realmService;
	private final UserService userService;
	private final CredentialService credentialService;
	private final TotpMfaService totpMfaService;
	private final EmailMfaService emailMfaService;
	private final PasskeyService passkeyService;
	private final AdminAccessService adminAccessService;

	AccountWebSupport(
			RealmService realmService,
			UserService userService,
			CredentialService credentialService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			PasskeyService passkeyService,
			AdminAccessService adminAccessService
	) {
		this.realmService = realmService;
		this.userService = userService;
		this.credentialService = credentialService;
		this.totpMfaService = totpMfaService;
		this.emailMfaService = emailMfaService;
		this.passkeyService = passkeyService;
		this.adminAccessService = adminAccessService;
	}

	WardenUserDetails requirePrincipalInRealm(Authentication authentication, Realm realm) {
		if (authentication == null || !(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Authentication required");
		}
		if (!realm.id().equals(userDetails.getRealmId())) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Cross-realm account access denied");
		}
		return userDetails;
	}

	User requireUserInRealm(Authentication authentication, Realm realm) {
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);
		return this.userService.getById(realm.id(), principal.getUserId());
	}

	void populateCommon(
			Model model,
			Realm realm,
			User user,
			String activeTab,
			CsrfToken csrfToken
	) {
		model.addAttribute("realm", realm);
		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("user", user);
		model.addAttribute("activeTab", activeTab);
		model.addAttribute("csrfHeaderName", csrfToken.getHeaderName());
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
		boolean adminAccess = canAccessAdminConsole(authentication, realm);
		model.addAttribute("canAccessAdminConsole", adminAccess);
		model.addAttribute("adminConsoleUrl", adminAccess ? resolveAdminConsoleReturnUrl(authentication) : "/admin");
	}

	void populateMfaAttributes(Model model, Realm realm, User user) {
		boolean mfaEnabled = this.totpMfaService.isMfaEnabled(realm.id(), user.id());
		boolean emailMfaEnabled = this.emailMfaService.isEmailMfaUsable(realm, user);
		boolean hasEmail = user.email() != null && !user.email().isBlank();
		boolean emailMfaEligible = hasEmail && user.emailVerified();
		boolean hasAnyEnrolledFactor = this.emailMfaService.hasAnyEnrolledMfaFactor(realm, user);
		boolean mfaRequiredForUser = isMfaRequiredForCurrentUser(realm);
		model.addAttribute("hasPassword", this.credentialService.hasPassword(realm.id(), user.id()));
		model.addAttribute("mfaEnabled", mfaEnabled);
		model.addAttribute("recoveryCodesEnabled", realm.recoveryCodesEnabled());
		model.addAttribute("mfaSetupRequired", mfaRequiredForUser && !hasAnyEnrolledFactor);
		model.addAttribute("canDisableTotp",
				!mfaRequiredForUser || this.emailMfaService.hasOtherEnrolledMfaFactorExcluding(realm, user, MfaFactorType.TOTP));
		model.addAttribute("emailMfaRealmEnabled", realm.emailMfaEnabled());
		model.addAttribute("emailMfaEnabled", emailMfaEnabled);
		model.addAttribute("emailMfaHasEmail", hasEmail);
		model.addAttribute("emailMfaEligible", emailMfaEligible);
		model.addAttribute("emailMfaMaskedEmail", hasEmail ? EmailMfaService.maskEmail(user.email()) : "");
		model.addAttribute("emailMfaCodeLength", realm.emailMfaCodeLength());
		model.addAttribute("emailMfaCodeLifetimeMinutes", realm.emailMfaCodeLifetimeMinutes());
		model.addAttribute("canDisableEmailMfa",
				!mfaRequiredForUser || this.emailMfaService.hasOtherEnrolledMfaFactorExcluding(realm, user, MfaFactorType.EMAIL));
		model.addAttribute("passkeysEnabled", realm.passkeysEnabled());
		model.addAttribute("passkeys", this.passkeyService.listPasskeys(realm.id(), user.id()));
		model.addAttribute("unusedRecoveryCodes",
				mfaEnabled ? this.totpMfaService.countUnusedRecoveryCodes(realm.id(), user.id()) : 0L);
		if (!model.containsAttribute("mfaSetupData")) {
			model.addAttribute("mfaSetupData",
					!mfaEnabled ? this.totpMfaService.findPendingEnrollment(realm, user).orElse(null) : null);
		}
		if (!model.containsAttribute("oneTimeRecoveryCodes")) {
			model.addAttribute("oneTimeRecoveryCodes", List.of());
		}
		if (!model.containsAttribute("mfaErrorMessage")) {
			model.addAttribute("mfaErrorMessage", null);
		}
		if (!model.containsAttribute("mfaStatusMessage")) {
			model.addAttribute("mfaStatusMessage", null);
		}
		if (!model.containsAttribute("emailMfaErrorMessage")) {
			model.addAttribute("emailMfaErrorMessage", null);
		}
		if (!model.containsAttribute("emailMfaStatusMessage")) {
			model.addAttribute("emailMfaStatusMessage", null);
		}
	}

	boolean isMfaRequiredForCurrentUser(Realm realm) {
		Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
		List<String> authorities = authentication == null
				? List.of()
				: authentication.getAuthorities().stream()
						.map(GrantedAuthority::getAuthority)
						.toList();
		UUID userId = (authentication != null && authentication.getPrincipal() instanceof WardenUserDetails userDetails)
				? userDetails.getUserId()
				: null;
		return this.adminAccessService.isMfaRequiredForUser(realm, userId, authorities);
	}

	static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

	static String emptyIfNull(String value) {
		return value != null ? value : "";
	}

	private String resolveAdminConsoleReturnUrl(Authentication authentication) {
		if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes) {
			HttpSession session = attributes.getRequest().getSession(false);
			if (session != null
					&& session.getAttribute(ADMIN_ACTIVE_REALM_SESSION_ATTRIBUTE) instanceof String storedRealm
					&& !storedRealm.isBlank()) {
				String trimmed = storedRealm.trim();
				Optional<Realm> matched = this.realmService.findByName(trimmed);
				if (matched.isPresent() && this.adminAccessService.canAccessRealm(authentication, trimmed)) {
					String candidate = "/admin/realms/" + matched.get().name();
					String safe = SafeRedirectValidator.sanitizeRelativePath(candidate, "/admin");
					if (safe != null) {
						return safe;
					}
				}
			}
		}
		return "/admin";
	}

	private boolean canAccessAdminConsole(Authentication authentication, Realm realm) {
		return realm != null && realm.isMaster() && this.adminAccessService.hasAdminConsoleAccess(authentication);
	}

}
