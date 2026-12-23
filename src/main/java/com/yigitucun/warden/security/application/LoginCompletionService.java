package com.yigitucun.warden.security.application;

import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.List;

import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.DelegatingSecurityContextRepository;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.stereotype.Service;

/**
 * Centralizes post-authentication login completion across form login, TOTP MFA verification,
 * federated IdP broker callbacks, and future authentication flows (such as Passkeys/WebAuthn).
 *
 * <p>Returns a {@link LoginCompletionResult} containing the resolved post-login target URL so
 * callers can either issue a standard HTTP 302 redirect or return the target URL in a JSON payload.
 */
@Service
public class LoginCompletionService {

	public static final String FORWARD_AUTH_REDIRECT_PARAM = "rd";
	public static final String MFA_SATISFIED_SESSION_ATTRIBUTE = "WARDEN_MFA_SATISFIED";

	private final RealmService realmService;
	private final UserService userService;
	private final GroupService groupService;
	private final UserSessionService userSessionService;
	private final TotpMfaService totpMfaService;
	private final RealmForwardAuthService realmForwardAuthService;
	private final SecurityContextRepository securityContextRepository;
	private final RequestCache requestCache;
	private final Clock clock;

	@Autowired
	public LoginCompletionService(
			RealmService realmService,
			UserService userService,
			GroupService groupService,
			UserSessionService userSessionService,
			TotpMfaService totpMfaService,
			RealmForwardAuthService realmForwardAuthService,
			RequestCache requestCache
	) {
		this(
				realmService,
				userService,
				groupService,
				userSessionService,
				totpMfaService,
				realmForwardAuthService,
				new DelegatingSecurityContextRepository(
						new RequestAttributeSecurityContextRepository(),
						new HttpSessionSecurityContextRepository()
				),
				requestCache != null ? requestCache : new HttpSessionRequestCache(),
				Clock.systemUTC()
		);
	}

	LoginCompletionService(
			RealmService realmService,
			UserService userService,
			GroupService groupService,
			UserSessionService userSessionService,
			TotpMfaService totpMfaService,
			RealmForwardAuthService realmForwardAuthService,
			SecurityContextRepository securityContextRepository,
			RequestCache requestCache,
			Clock clock
	) {
		this.realmService = realmService;
		this.userService = userService;
		this.groupService = groupService;
		this.userSessionService = userSessionService;
		this.totpMfaService = totpMfaService;
		this.realmForwardAuthService = realmForwardAuthService;
		this.securityContextRepository = securityContextRepository;
		this.requestCache = requestCache;
		this.clock = clock;
	}

	/**
	 * Completes login for flows that have already authenticated a {@link User} outside Spring
	 * Security's form-login filter (such as TOTP MFA verification, federated IdP broker callbacks,
	 * or Passkey verification).
	 *
	 * @param realm the validated current realm
	 * @param user the authenticated user within {@code realm}
	 * @param mfaSatisfied {@code true} if MFA has already been satisfied by this flow (e.g. TOTP or UV passkey)
	 * @param checkMfaEnrollment {@code true} to redirect to MFA enrollment when {@code realm.mfaRequired()} is enabled
	 */
	public LoginCompletionResult completeUserLogin(
			Realm realm,
			User user,
			boolean mfaSatisfied,
			boolean checkMfaEnrollment,
			HttpServletRequest request,
			HttpServletResponse response
	) {
		Instant now = Instant.now(this.clock);
		if (!mfaSatisfied && this.totpMfaService.isMfaEnabled(realm.id(), user.id())) {
			clearSecurityContext(request, response);
			request.getSession(true);
			request.changeSessionId();
			HttpSession pendingSession = request.getSession(true);
			pendingSession.removeAttribute(MFA_SATISFIED_SESSION_ATTRIBUTE);
			pendingSession.setAttribute(
					PendingMfaAuthentication.SESSION_ATTRIBUTE,
					PendingMfaAuthentication.create(realm.id(), realm.name(), user.id(), user.username(), now)
			);
			return new LoginCompletionResult(
					LoginCompletionResult.Status.MFA_REQUIRED,
					request.getContextPath() + "/realms/" + realm.name() + "/login/mfa",
					null
			);
		}

		request.getSession(true);
		String newSessionId = request.changeSessionId();
		HttpSession activeSession = request.getSession(true);
		if (mfaSatisfied) {
			activeSession.setAttribute(MFA_SATISFIED_SESSION_ATTRIBUTE, Boolean.TRUE);
		}
		else {
			activeSession.removeAttribute(MFA_SATISFIED_SESSION_ATTRIBUTE);
		}
		this.userService.resetFailedLoginAttempts(realm.id(), user.id());

		List<String> roles = this.groupService.findEffectiveRoleNamesByUser(realm.id(), user.id());
		WardenUserDetails userDetails = new WardenUserDetails(
				realm.id(),
				user.id(),
				user.username(),
				null,
				true,
				true,
				roles
		);
		UsernamePasswordAuthenticationToken authToken = UsernamePasswordAuthenticationToken.authenticated(
				userDetails,
				null,
				userDetails.getAuthorities()
		);

		SecurityContext context = SecurityContextHolder.createEmptyContext();
		context.setAuthentication(authToken);
		SecurityContextHolder.setContext(context);
		this.securityContextRepository.saveContext(context, request, response);

		this.userSessionService.recordSession(
				realm.id(),
				user.id(),
				newSessionId,
				request.getRemoteAddr(),
				request.getHeader("User-Agent")
		);

		if (checkMfaEnrollment && realm.mfaRequired()) {
			return new LoginCompletionResult(
					LoginCompletionResult.Status.MFA_ENROLLMENT_REQUIRED,
					request.getContextPath() + "/realms/" + realm.name() + "/account/security?mfaRequired",
					authToken
			);
		}

		String targetUrl = resolvePostLoginTargetUrl(realm.id(), request, response);
		return new LoginCompletionResult(LoginCompletionResult.Status.AUTHENTICATED, targetUrl, authToken);
	}

	/**
	 * Completes form-based login after Spring Security has already authenticated the principal
	 * and applied session fixation protection.
	 */
	public LoginCompletionResult completeFormLogin(
			Authentication authentication,
			HttpServletRequest request,
			HttpServletResponse response
	) {
		if (authentication == null || !(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			String targetUrl = resolveSavedRequestOrDefault(request, response);
			return new LoginCompletionResult(LoginCompletionResult.Status.AUTHENTICATED, targetUrl, authentication);
		}

		Realm realm = this.realmService.findById(userDetails.getRealmId())
				.orElseGet(() -> RealmContext.currentOptional().orElse(null));
		String realmName = realm != null
				? realm.name()
				: RealmContext.currentOptional().map(Realm::name).orElse(Realm.MASTER_NAME);

		if (this.totpMfaService.isMfaEnabled(userDetails.getRealmId(), userDetails.getUserId())) {
			clearSecurityContext(request, response);
			HttpSession session = request.getSession(true);
			session.removeAttribute(MFA_SATISFIED_SESSION_ATTRIBUTE);
			session.setAttribute(
					PendingMfaAuthentication.SESSION_ATTRIBUTE,
					PendingMfaAuthentication.create(
							userDetails.getRealmId(),
							realmName,
							userDetails.getUserId(),
							userDetails.getUsername(),
							Instant.now(this.clock)
					)
			);
			return new LoginCompletionResult(
					LoginCompletionResult.Status.MFA_REQUIRED,
					request.getContextPath() + "/realms/" + realmName + "/login/mfa",
					null
			);
		}

		HttpSession session = request.getSession(false);
		if (session != null) {
			session.removeAttribute(MFA_SATISFIED_SESSION_ATTRIBUTE);
			this.userSessionService.recordSession(
					userDetails.getRealmId(),
					userDetails.getUserId(),
					session.getId(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
		}

		if (realm != null && realm.mfaRequired()) {
			return new LoginCompletionResult(
					LoginCompletionResult.Status.MFA_ENROLLMENT_REQUIRED,
					request.getContextPath() + "/realms/" + realmName + "/account/security?mfaRequired",
					authentication
			);
		}

		String targetUrl = resolvePostLoginTargetUrl(userDetails.getRealmId(), request, response);
		return new LoginCompletionResult(LoginCompletionResult.Status.AUTHENTICATED, targetUrl, authentication);
	}

	private void clearSecurityContext(HttpServletRequest request, HttpServletResponse response) {
		SecurityContextHolder.clearContext();
		this.securityContextRepository.saveContext(SecurityContextHolder.createEmptyContext(), request, response);
	}

	private String resolvePostLoginTargetUrl(
			java.util.UUID realmId,
			HttpServletRequest request,
			HttpServletResponse response
	) {
		String validatedForwardAuthRedirect = this.realmForwardAuthService.validateReturnUrlForRealm(
				realmId,
				request.getParameter(FORWARD_AUTH_REDIRECT_PARAM)
		);
		if (validatedForwardAuthRedirect != null) {
			return validatedForwardAuthRedirect;
		}
		return resolveSavedRequestOrDefault(request, response);
	}

	private String resolveSavedRequestOrDefault(HttpServletRequest request, HttpServletResponse response) {
		SavedRequest savedRequest = this.requestCache.getRequest(request, response);
		if (savedRequest != null) {
			this.requestCache.removeRequest(request, response);
			String redirectUrl = savedRequest.getRedirectUrl();
			if (isAllowedSavedRedirectTarget(redirectUrl, request.getContextPath())) {
				return redirectUrl;
			}
		}
		return request.getContextPath() + "/";
	}

	private static boolean isAllowedSavedRedirectTarget(String redirectUrl, String contextPath) {
		if (redirectUrl == null || redirectUrl.isBlank()) {
			return false;
		}
		String path;
		try {
			path = URI.create(redirectUrl).getPath();
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
		if (path == null) {
			return false;
		}
		if (contextPath != null && !contextPath.isEmpty() && path.startsWith(contextPath)) {
			path = path.substring(contextPath.length());
		}
		return !path.startsWith("/.well-known/")
				&& !"/favicon.ico".equals(path)
				&& !"/robots.txt".equals(path)
				&& !"/error".equals(path)
				&& !path.startsWith("/error/");
	}

}
