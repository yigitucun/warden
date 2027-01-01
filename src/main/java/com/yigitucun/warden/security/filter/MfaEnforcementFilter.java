package com.yigitucun.warden.security.filter;

import java.io.IOException;
import java.util.Optional;

import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.application.AdminAccessService;
import com.yigitucun.warden.security.application.LoginCompletionService;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.web.HtmxRedirectSupport;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

public class MfaEnforcementFilter extends OncePerRequestFilter {

	private final RealmService realmService;
	private final TotpMfaService totpMfaService;
	private final EmailMfaService emailMfaService;
	private final PasskeyService passkeyService;
	private final @Nullable AdminAccessService adminAccessService;
	private final @Nullable RequestMatcher requestMatcher;

	public MfaEnforcementFilter(RealmService realmService, TotpMfaService totpMfaService) {
		this(realmService, totpMfaService, null, null, null, null);
	}

	public MfaEnforcementFilter(
			RealmService realmService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			PasskeyService passkeyService
	) {
		this(realmService, totpMfaService, emailMfaService, passkeyService, null, null);
	}

	public MfaEnforcementFilter(
			RealmService realmService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			PasskeyService passkeyService,
			@Nullable AdminAccessService adminAccessService
	) {
		this(realmService, totpMfaService, emailMfaService, passkeyService, adminAccessService, null);
	}

	public MfaEnforcementFilter(
			RealmService realmService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			PasskeyService passkeyService,
			@Nullable RequestMatcher requestMatcher
	) {
		this(realmService, totpMfaService, emailMfaService, passkeyService, null, requestMatcher);
	}

	public MfaEnforcementFilter(
			RealmService realmService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			PasskeyService passkeyService,
			@Nullable AdminAccessService adminAccessService,
			@Nullable RequestMatcher requestMatcher
	) {
		this.realmService = realmService;
		this.totpMfaService = totpMfaService;
		this.emailMfaService = emailMfaService;
		this.passkeyService = passkeyService;
		this.adminAccessService = adminAccessService;
		this.requestMatcher = requestMatcher;
	}

	@Override
	protected boolean shouldNotFilter(HttpServletRequest request) {
		return this.requestMatcher != null && !this.requestMatcher.matches(request);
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
				if (realmOpt.isPresent()) {
					Realm userRealm = realmOpt.get();
					java.util.List<String> roleNames = authentication.getAuthorities().stream()
							.map(org.springframework.security.core.GrantedAuthority::getAuthority)
							.toList();
					boolean mfaRequired = this.adminAccessService != null
							? this.adminAccessService.isMfaRequiredForUser(userRealm, userDetails.getUserId(), roleNames)
							: userRealm.isMfaRequiredForRoles(roleNames);
					if (mfaRequired) {
						HttpSession session = request.getSession(false);
						boolean mfaSatisfiedInSession = session != null
								&& Boolean.TRUE.equals(session.getAttribute(LoginCompletionService.MFA_SATISFIED_SESSION_ATTRIBUTE));
						if (!mfaSatisfiedInSession
								&& !isAllowedDuringMandatoryEnrollment(path, userRealm.name())
								&& !hasInteractiveMfaFactor(userRealm, userDetails)) {
							HtmxRedirectSupport.sendRedirect(
									request,
									response,
									request.getContextPath() + "/realms/" + userRealm.name() + "/account/security?mfaRequired");
							return;
						}
					}
				}
			}
		}
		filterChain.doFilter(request, response);
	}

	private boolean hasInteractiveMfaFactor(Realm realm, WardenUserDetails userDetails) {
		if (realm.totpMfaEnabled() && this.totpMfaService.isMfaEnabled(realm.id(), userDetails.getUserId())) {
			return true;
		}
		if (this.emailMfaService != null && this.emailMfaService.isEmailMfaUsable(realm, userDetails.getUserId())) {
			return true;
		}
		return this.passkeyService != null
				&& realm.isWebAuthnMfaUsable()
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
