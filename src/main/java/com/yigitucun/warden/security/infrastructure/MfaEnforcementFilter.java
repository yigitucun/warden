package com.yigitucun.warden.security.infrastructure;

import java.io.IOException;
import java.util.Optional;

import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.application.LoginCompletionService;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

public class MfaEnforcementFilter extends OncePerRequestFilter {

	private final RealmService realmService;
	private final TotpMfaService totpMfaService;
	private final EmailMfaService emailMfaService;
	private final PasskeyService passkeyService;

	public MfaEnforcementFilter(RealmService realmService, TotpMfaService totpMfaService) {
		this(realmService, totpMfaService, null, null);
	}

	public MfaEnforcementFilter(
			RealmService realmService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			PasskeyService passkeyService
	) {
		this.realmService = realmService;
		this.totpMfaService = totpMfaService;
		this.emailMfaService = emailMfaService;
		this.passkeyService = passkeyService;
	}

	@Override
	protected void doFilterInternal(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain filterChain
	) throws ServletException, IOException {
		Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
		if (authentication != null
				&& authentication.isAuthenticated()
				&& authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
			String path = request.getRequestURI().substring(request.getContextPath().length());
			if (!isStaticOrHealthPath(path)) {
				Optional<Realm> realmOpt = RealmContext.currentOptional()
						.filter(realm -> realm.id().equals(userDetails.getRealmId()))
						.or(() -> this.realmService.findById(userDetails.getRealmId()));
				if (realmOpt.isPresent() && realmOpt.get().isMfaAlwaysRequired()) {
					Realm userRealm = realmOpt.get();
					HttpSession session = request.getSession(false);
					boolean mfaSatisfiedInSession = session != null
							&& Boolean.TRUE.equals(session.getAttribute(LoginCompletionService.MFA_SATISFIED_SESSION_ATTRIBUTE));
					if (!mfaSatisfiedInSession
							&& !isAllowedDuringMandatoryEnrollment(path, userRealm.name())
							&& !hasAnyEnrolledFactor(userRealm, userDetails)) {
						response.sendRedirect(
								request.getContextPath() + "/realms/" + userRealm.name() + "/account/security?mfaRequired");
						return;
					}
				}
			}
		}
		filterChain.doFilter(request, response);
	}

	private boolean hasAnyEnrolledFactor(Realm realm, WardenUserDetails userDetails) {
		if (this.totpMfaService.isMfaEnabled(realm.id(), userDetails.getUserId())) {
			return true;
		}
		if (this.emailMfaService != null && this.emailMfaService.isEmailMfaUsable(realm, userDetails.getUserId())) {
			return true;
		}
		return realm.passkeysEnabled()
				&& this.passkeyService != null
				&& this.passkeyService.hasPasskeys(realm.id(), userDetails.getUserId());
	}

	private static boolean isStaticOrHealthPath(String path) {
		return path.startsWith("/css/")
				|| path.startsWith("/js/")
				|| path.startsWith("/fonts/")
				|| path.startsWith("/images/")
				|| path.startsWith("/actuator/health");
	}

	private static boolean isAllowedDuringMandatoryEnrollment(String path, String realmName) {
		String prefix = "/realms/" + realmName;
		return path.equals(prefix + "/account/security")
				|| path.startsWith(prefix + "/account/mfa/")
				|| path.equals(prefix + "/account/passkeys")
				|| path.startsWith(prefix + "/account/passkeys/")
				|| path.equals(prefix + "/logout");
	}

}
