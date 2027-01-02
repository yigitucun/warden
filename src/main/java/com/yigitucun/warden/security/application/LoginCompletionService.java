package com.yigitucun.warden.security.application;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService;
import com.yigitucun.warden.organization.application.OrganizationAuthContextService.ResolvedOrganizationAuthContext;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.security.domain.MfaCompletionMethod;
import com.yigitucun.warden.security.domain.PendingHomeRealmLogin;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.ErrorPageNavigationPort;
import com.yigitucun.warden.web.SafeRedirectValidator;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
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
 * Centralizes post-authentication login completion across form login, TOTP/Email MFA verification,
 * federated IdP broker callbacks, and future authentication flows (such as Passkeys/WebAuthn).
 *
 * <p>Returns a {@link LoginCompletionResult} containing the resolved post-login target URL so
 * callers can either issue a standard HTTP 302 redirect or return the target URL in a JSON payload.
 */
@Service
public class LoginCompletionService implements ErrorPageNavigationPort {

	public static final String FORWARD_AUTH_REDIRECT_PARAM = "rd";
	public static final String MFA_SATISFIED_SESSION_ATTRIBUTE = "WARDEN_MFA_SATISFIED";
	public static final String AUTH_TIME_SESSION_ATTRIBUTE = "WARDEN_AUTH_TIME";
	public static final String AUTH_METHODS_SESSION_ATTRIBUTE = "WARDEN_AUTH_METHODS";
	public static final String OIDC_REAUTH_PENDING_SESSION_ATTRIBUTE = "WARDEN_OIDC_REAUTH_PENDING";
	public static final String OIDC_REAUTH_SATISFIED_SESSION_ATTRIBUTE = "WARDEN_OIDC_REAUTH_SATISFIED";
	private static final String ADMIN_AUTHORITY = "ROLE_" + Role.ADMIN_ROLE_NAME;

	private final RealmService realmService;
	private final UserService userService;
	private final GroupService groupService;
	private final UserSessionService userSessionService;
	private final TotpMfaService totpMfaService;
	private final EmailMfaService emailMfaService;
	private final RealmForwardAuthService realmForwardAuthService;
	private final SecurityContextRepository securityContextRepository;
	private final RequestCache requestCache;
	private final Clock clock;
	private final @Nullable OrganizationAuthContextService organizationAuthContextService;
	private final @Nullable AuditLogService auditLogService;
	private final @Nullable TrustedDeviceService trustedDeviceService;
	private final @Nullable PasskeyService passkeyService;
	private final @Nullable AdminAccessService adminAccessService;

	public LoginCompletionService(
			RealmService realmService,
			UserService userService,
			GroupService groupService,
			UserSessionService userSessionService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			RealmForwardAuthService realmForwardAuthService,
			RequestCache requestCache
	) {
		this(
				realmService,
				userService,
				groupService,
				userSessionService,
				totpMfaService,
				emailMfaService,
				realmForwardAuthService,
				requestCache,
				null,
				null,
				null,
				null
		);
	}

	@Autowired
	public LoginCompletionService(
			RealmService realmService,
			UserService userService,
			GroupService groupService,
			UserSessionService userSessionService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			RealmForwardAuthService realmForwardAuthService,
			RequestCache requestCache,
			@Nullable OrganizationAuthContextService organizationAuthContextService,
			@Nullable AuditLogService auditLogService,
			@Nullable TrustedDeviceService trustedDeviceService,
			@Nullable PasskeyService passkeyService,
			@Nullable AdminAccessService adminAccessService
	) {
		this(
				realmService,
				userService,
				groupService,
				userSessionService,
				totpMfaService,
				emailMfaService,
				realmForwardAuthService,
				new DelegatingSecurityContextRepository(
						new RequestAttributeSecurityContextRepository(),
						new HttpSessionSecurityContextRepository()
				),
				requestCache != null ? requestCache : new HttpSessionRequestCache(),
				Clock.systemUTC(),
				organizationAuthContextService,
				auditLogService,
				trustedDeviceService,
				passkeyService,
				adminAccessService
		);
	}

	public LoginCompletionService(
			RealmService realmService,
			UserService userService,
			GroupService groupService,
			UserSessionService userSessionService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			RealmForwardAuthService realmForwardAuthService,
			RequestCache requestCache,
			@Nullable OrganizationAuthContextService organizationAuthContextService,
			@Nullable AuditLogService auditLogService,
			@Nullable TrustedDeviceService trustedDeviceService,
			@Nullable PasskeyService passkeyService
	) {
		this(
				realmService,
				userService,
				groupService,
				userSessionService,
				totpMfaService,
				emailMfaService,
				realmForwardAuthService,
				requestCache,
				organizationAuthContextService,
				auditLogService,
				trustedDeviceService,
				passkeyService,
				null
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
		this(
				realmService,
				userService,
				groupService,
				userSessionService,
				totpMfaService,
				null,
				realmForwardAuthService,
				securityContextRepository,
				requestCache,
				clock,
				null,
				null,
				null,
				null
		);
	}

	LoginCompletionService(
			RealmService realmService,
			UserService userService,
			GroupService groupService,
			UserSessionService userSessionService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			RealmForwardAuthService realmForwardAuthService,
			SecurityContextRepository securityContextRepository,
			RequestCache requestCache,
			Clock clock
	) {
		this(
				realmService,
				userService,
				groupService,
				userSessionService,
				totpMfaService,
				emailMfaService,
				realmForwardAuthService,
				securityContextRepository,
				requestCache,
				clock,
				null,
				null,
				null,
				null
		);
	}

	public LoginCompletionService(
			RealmService realmService,
			UserService userService,
			GroupService groupService,
			UserSessionService userSessionService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			RealmForwardAuthService realmForwardAuthService,
			SecurityContextRepository securityContextRepository,
			RequestCache requestCache,
			Clock clock,
			@Nullable OrganizationAuthContextService organizationAuthContextService,
			@Nullable AuditLogService auditLogService
	) {
		this(
				realmService,
				userService,
				groupService,
				userSessionService,
				totpMfaService,
				emailMfaService,
				realmForwardAuthService,
				securityContextRepository,
				requestCache,
				clock,
				organizationAuthContextService,
				auditLogService,
				null,
				null
		);
	}

	public LoginCompletionService(
			RealmService realmService,
			UserService userService,
			GroupService groupService,
			UserSessionService userSessionService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			RealmForwardAuthService realmForwardAuthService,
			SecurityContextRepository securityContextRepository,
			RequestCache requestCache,
			Clock clock,
			@Nullable OrganizationAuthContextService organizationAuthContextService,
			@Nullable AuditLogService auditLogService,
			@Nullable TrustedDeviceService trustedDeviceService,
			@Nullable PasskeyService passkeyService
	) {
		this(
				realmService,
				userService,
				groupService,
				userSessionService,
				totpMfaService,
				emailMfaService,
				realmForwardAuthService,
				securityContextRepository,
				requestCache,
				clock,
				organizationAuthContextService,
				auditLogService,
				trustedDeviceService,
				passkeyService,
				null
		);
	}

	public LoginCompletionService(
			RealmService realmService,
			UserService userService,
			GroupService groupService,
			UserSessionService userSessionService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			RealmForwardAuthService realmForwardAuthService,
			SecurityContextRepository securityContextRepository,
			RequestCache requestCache,
			Clock clock,
			@Nullable OrganizationAuthContextService organizationAuthContextService,
			@Nullable AuditLogService auditLogService,
			@Nullable TrustedDeviceService trustedDeviceService,
			@Nullable PasskeyService passkeyService,
			@Nullable AdminAccessService adminAccessService
	) {
		this.realmService = realmService;
		this.userService = userService;
		this.groupService = groupService;
		this.userSessionService = userSessionService;
		this.totpMfaService = totpMfaService;
		this.emailMfaService = emailMfaService;
		this.realmForwardAuthService = realmForwardAuthService;
		this.securityContextRepository = securityContextRepository;
		this.requestCache = requestCache;
		this.clock = clock;
		this.organizationAuthContextService = organizationAuthContextService;
		this.auditLogService = auditLogService;
		this.trustedDeviceService = trustedDeviceService;
		this.passkeyService = passkeyService;
		this.adminAccessService = adminAccessService;
	}

	public static List<String> resolveAuthMethods(
			PendingMfaAuthentication.@Nullable PrimaryAuthMethod primary,
			@Nullable MfaCompletionMethod secondFactor
	) {
		Set<String> methods = new LinkedHashSet<>();
		if (primary != null) {
			switch (primary) {
				case PASSWORD -> methods.add("pwd");
				case EMAIL_OTP, MAGIC_LINK -> methods.add("otp");
				case PASSKEY_NON_UV -> methods.add("hwk");
				case PASSKEY_UV -> {
					methods.add("hwk");
					methods.add("user");
					methods.add("mfa");
				}
				case FEDERATED_IDP -> methods.add("fed");
			}
		}
		if (secondFactor != null) {
			switch (secondFactor) {
				case TOTP, EMAIL -> methods.add("otp");
				case WEBAUTHN -> methods.add("hwk");
				case WEBAUTHN_UV -> {
					methods.add("hwk");
					methods.add("user");
				}
				case RECOVERY_CODE -> methods.add("kba");
			}
			methods.add("mfa");
		}
		return List.copyOf(methods);
	}

	/**
	 * Completes login for flows that have already authenticated a {@link User} outside Spring
	 * Security's form-login filter (such as TOTP/Email MFA verification, federated IdP broker callbacks,
	 * or Passkey verification).
	 *
	 * @param realm the validated current realm
	 * @param user the authenticated user within {@code realm}
	 * @param mfaSatisfied {@code true} if MFA has already been satisfied by this flow (e.g. TOTP, Email OTP, or UV passkey)
	 * @param checkMfaEnrollment {@code true} to redirect to MFA enrollment when {@code realm.isMfaAlwaysRequired()} is enabled
	 */
	public LoginCompletionResult completeUserLogin(
			Realm realm,
			User user,
			boolean mfaSatisfied,
			boolean checkMfaEnrollment,
			HttpServletRequest request,
			HttpServletResponse response
	) {
		return completeUserLogin(
				realm,
				user,
				mfaSatisfied,
				checkMfaEnrollment,
				PendingMfaAuthentication.PrimaryAuthMethod.PASSWORD,
				null,
				request,
				response
		);
	}

	public LoginCompletionResult completeUserLogin(
			Realm realm,
			User user,
			boolean mfaSatisfied,
			boolean checkMfaEnrollment,
			PendingMfaAuthentication.PrimaryAuthMethod primaryAuthMethod,
			@Nullable String primaryCredentialId,
			HttpServletRequest request,
			HttpServletResponse response
	) {
		return completeUserLogin(
				realm,
				user,
				mfaSatisfied,
				checkMfaEnrollment,
				primaryAuthMethod,
				primaryCredentialId,
				null,
				request,
				response
		);
	}

	public LoginCompletionResult completeUserLogin(
			Realm realm,
			User user,
			boolean mfaSatisfied,
			boolean checkMfaEnrollment,
			PendingMfaAuthentication.PrimaryAuthMethod primaryAuthMethod,
			@Nullable String primaryCredentialId,
			@Nullable MfaCompletionMethod completedMfaMethod,
			HttpServletRequest request,
			HttpServletResponse response
	) {
		LoginCompletionResult orgDenied = enforceOrganizationMembership(
				realm, realm.name(), user.id(), user.username(), request, response);
		if (orgDenied != null) {
			return orgDenied;
		}
		PendingMfaAuthentication.PrimaryAuthMethod effectivePrimary =
				primaryAuthMethod != null ? primaryAuthMethod : PendingMfaAuthentication.PrimaryAuthMethod.PASSWORD;
		Instant now = Instant.now(this.clock);
		if (!mfaSatisfied) {
			if (hasDistinctInteractiveMfaAvailable(realm, user, effectivePrimary)) {
				clearSecurityContext(request, response);
				request.getSession(true);
				request.changeSessionId();
				HttpSession pendingSession = request.getSession(true);
				pendingSession.removeAttribute(MFA_SATISFIED_SESSION_ATTRIBUTE);
				pendingSession.setAttribute(
						PendingMfaAuthentication.SESSION_ATTRIBUTE,
						PendingMfaAuthentication.create(
								realm.id(),
								realm.name(),
								user.id(),
								user.username(),
								now,
								effectivePrimary,
								primaryCredentialId
						)
				);
				return new LoginCompletionResult(
						LoginCompletionResult.Status.MFA_REQUIRED,
						request.getContextPath() + "/realms/" + realm.name() + "/login/mfa",
						null
				);
			}
			if (isInteractiveMfaAvailable(realm, user)) {
				clearSecurityContext(request, response);
				if (this.auditLogService != null) {
					this.auditLogService.record(
							realm.id(),
							user.id(),
							user.username(),
							AuditAction.LOGIN_FAILURE,
							"USER",
							user.id().toString(),
							request.getRemoteAddr(),
							request.getHeader("User-Agent"),
							"reason=mfa_distinct_factor_required, primary=" + effectivePrimary.name()
					);
				}
				return new LoginCompletionResult(
						LoginCompletionResult.Status.DENIED,
						request.getContextPath() + "/realms/" + realm.name() + "/login?error=mfa_distinct_factor",
						null,
						false
				);
			}
		}

		request.getSession(true);
		String newSessionId = request.changeSessionId();
		HttpSession activeSession = request.getSession(true);
		activeSession.removeAttribute(PendingHomeRealmLogin.SESSION_ATTRIBUTE);
		if (mfaSatisfied) {
			activeSession.setAttribute(MFA_SATISFIED_SESSION_ATTRIBUTE, Boolean.TRUE);
		}
		else {
			activeSession.removeAttribute(MFA_SATISFIED_SESSION_ATTRIBUTE);
		}
		recordInteractiveAuthentication(
				activeSession,
				now,
				resolveAuthMethods(effectivePrimary, completedMfaMethod)
		);
		if (user.failedLoginAttempts() > 0 || user.lockedUntil() != null) {
			this.userService.resetFailedLoginAttempts(realm.id(), user.id());
		}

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
		List<GrantedAuthority> authorities = new ArrayList<>(userDetails.getAuthorities());
		authorities.add(FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.AUTHORIZATION_CODE_AUTHORITY)
				.issuedAt(now)
				.build());
		UsernamePasswordAuthenticationToken authToken = UsernamePasswordAuthenticationToken.authenticated(
				userDetails,
				null,
				authorities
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

		if (checkMfaEnrollment && isMfaRequiredForUser(realm, user.id(), roles)) {
			return new LoginCompletionResult(
					LoginCompletionResult.Status.MFA_ENROLLMENT_REQUIRED,
					request.getContextPath() + "/realms/" + realm.name() + "/account/security?mfaRequired",
					authToken
			);
		}

		ResolvedRedirect target = resolvePostLoginTargetUrl(realm, authToken, request, response);
		return new LoginCompletionResult(
				LoginCompletionResult.Status.AUTHENTICATED,
				target.url(),
				authToken,
				target.external()
		);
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
			String targetUrl = resolveSavedRequestOrDefault(authentication, null, request, response);
			return new LoginCompletionResult(LoginCompletionResult.Status.AUTHENTICATED, targetUrl, authentication, false);
		}

		Realm realm = RealmContext.currentOptional()
				.filter(current -> current.id().equals(userDetails.getRealmId()))
				.orElseGet(() -> this.realmService.findById(userDetails.getRealmId())
						.orElseGet(() -> RealmContext.currentOptional().orElse(null)));
		String realmName = realm != null
				? realm.name()
				: RealmContext.currentOptional().map(Realm::name).orElse(Realm.MASTER_NAME);

		LoginCompletionResult orgDenied = enforceOrganizationMembership(
				realm, realmName, userDetails.getUserId(), userDetails.getUsername(), request, response);
		if (orgDenied != null) {
			return orgDenied;
		}

		boolean mfaEnabled;
		if (userDetails.getMfaEnabled() != null) {
			mfaEnabled = userDetails.getMfaEnabled();
		}
		else {
			mfaEnabled = (realm == null || realm.totpMfaEnabled())
					&& this.totpMfaService.isMfaEnabled(userDetails.getRealmId(), userDetails.getUserId())
					|| (realm != null
							&& this.emailMfaService != null
							&& this.emailMfaService.isEmailMfaUsable(realm, userDetails.getUserId()))
					|| (realm != null
							&& this.passkeyService != null
							&& realm.isWebAuthnMfaUsable()
							&& this.passkeyService.hasPasskeys(realm.id(), userDetails.getUserId()));
		}
		boolean trustedDeviceBypassed = false;
		if (mfaEnabled && realm != null && this.trustedDeviceService != null) {
			trustedDeviceBypassed = this.trustedDeviceService.tryConsumeTrustedDevice(
					realm, userDetails.getUserId(), request, response);
		}
		if (mfaEnabled && !trustedDeviceBypassed) {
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
							Instant.now(this.clock),
							PendingMfaAuthentication.PrimaryAuthMethod.PASSWORD,
							null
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
			session.removeAttribute(PendingHomeRealmLogin.SESSION_ATTRIBUTE);
			if (trustedDeviceBypassed) {
				session.setAttribute(MFA_SATISFIED_SESSION_ATTRIBUTE, Boolean.TRUE);
				if (this.auditLogService != null && realm != null) {
					this.auditLogService.record(
							realm.id(),
							userDetails.getUserId(),
							userDetails.getUsername(),
							AuditAction.TRUSTED_DEVICE_BYPASSED_MFA,
							"USER",
							userDetails.getUserId().toString(),
							request.getRemoteAddr(),
							request.getHeader("User-Agent"),
							null
					);
				}
			}
			else {
				session.removeAttribute(MFA_SATISFIED_SESSION_ATTRIBUTE);
			}
			recordInteractiveAuthentication(
					session,
					Instant.now(this.clock),
					resolveAuthMethods(PendingMfaAuthentication.PrimaryAuthMethod.PASSWORD, null)
			);
			this.userSessionService.recordSession(
					userDetails.getRealmId(),
					userDetails.getUserId(),
					session.getId(),
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
		}

		if (realm != null && !trustedDeviceBypassed) {
			List<String> roleNames = authentication.getAuthorities().stream()
					.map(org.springframework.security.core.GrantedAuthority::getAuthority)
					.toList();
			if (isMfaRequiredForUser(realm, userDetails.getUserId(), roleNames)) {
				return new LoginCompletionResult(
						LoginCompletionResult.Status.MFA_ENROLLMENT_REQUIRED,
						request.getContextPath() + "/realms/" + realmName + "/account/security?mfaRequired",
						authentication
				);
			}
		}

		ResolvedRedirect target = resolvePostLoginTargetUrl(realm, authentication, request, response);
		return new LoginCompletionResult(
				LoginCompletionResult.Status.AUTHENTICATED,
				target.url(),
				authentication,
				target.external()
		);
	}

	@Override
	public boolean isMasterAdmin(Authentication authentication) {
		return isMasterAdmin(authentication, null);
	}

	@Override
	public String resolveAccountPath(Authentication authentication) {
		String realmSlug = resolveSessionRealmSlug(authentication, null);
		if (realmSlug == null) {
			return null;
		}
		return SafeRedirectValidator.sanitizeRelativePath("/realms/" + realmSlug + "/account", null);
	}

	private boolean hasDistinctInteractiveMfaAvailable(
			Realm realm,
			User user,
			PendingMfaAuthentication.PrimaryAuthMethod primaryAuthMethod
	) {
		if (realm.totpMfaEnabled() && this.totpMfaService.isMfaEnabled(realm.id(), user.id())) {
			return true;
		}
		boolean emailAllowed = primaryAuthMethod != PendingMfaAuthentication.PrimaryAuthMethod.EMAIL_OTP
				&& primaryAuthMethod != PendingMfaAuthentication.PrimaryAuthMethod.MAGIC_LINK;
		if (emailAllowed && this.emailMfaService != null && this.emailMfaService.isEmailMfaUsable(realm, user)) {
			return true;
		}
		return this.passkeyService != null
				&& realm.isWebAuthnMfaUsable()
				&& this.passkeyService.hasPasskeys(realm.id(), user.id());
	}

	private boolean isInteractiveMfaAvailable(Realm realm, User user) {
		if (realm.totpMfaEnabled() && this.totpMfaService.isMfaEnabled(realm.id(), user.id())) {
			return true;
		}
		if (this.emailMfaService != null && this.emailMfaService.isEmailMfaUsable(realm, user)) {
			return true;
		}
		return this.passkeyService != null
				&& realm.isWebAuthnMfaUsable()
				&& this.passkeyService.hasPasskeys(realm.id(), user.id());
	}

	private boolean hasAnyEnrolledMfaFactor(Realm realm, User user) {
		if (this.emailMfaService != null) {
			return this.emailMfaService.hasAnyEnrolledMfaFactor(realm, user);
		}
		return this.totpMfaService.isMfaEnabled(realm.id(), user.id());
	}

	private boolean hasAnyEnrolledMfaFactor(Realm realm, UUID userId) {
		if (this.emailMfaService != null) {
			return this.emailMfaService.hasAnyEnrolledMfaFactor(realm, userId);
		}
		return this.totpMfaService.isMfaEnabled(realm.id(), userId);
	}

	private boolean isMasterAdmin(Authentication authentication, Realm resolvedRealm) {
		if (this.adminAccessService != null) {
			return this.adminAccessService.isSuperAdmin(authentication);
		}
		if (authentication == null || !authentication.isAuthenticated()) {
			return false;
		}
		if (!(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			return false;
		}
		boolean hasAdminRole = authentication.getAuthorities().stream()
				.anyMatch(authority -> ADMIN_AUTHORITY.equals(authority.getAuthority()));
		if (!hasAdminRole) {
			return false;
		}
		if (resolvedRealm != null && resolvedRealm.id().equals(userDetails.getRealmId())) {
			return resolvedRealm.isMaster();
		}
		return this.realmService.findByName(Realm.MASTER_NAME)
				.map(master -> master.id().equals(userDetails.getRealmId()))
				.orElse(false);
	}

	private String resolveSessionRealmSlug(Authentication authentication, Realm resolvedRealm) {
		if (resolvedRealm != null && resolvedRealm.name() != null && !resolvedRealm.name().isBlank()) {
			return resolvedRealm.name();
		}
		if (authentication == null || !authentication.isAuthenticated()) {
			return null;
		}
		if (!(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			return null;
		}
		return this.realmService.findById(userDetails.getRealmId())
				.map(Realm::name)
				.filter(name -> !name.isBlank())
				.orElse(null);
	}

	private @Nullable LoginCompletionResult enforceOrganizationMembership(
			@Nullable Realm realm,
			String realmName,
			UUID userId,
			String username,
			HttpServletRequest request,
			HttpServletResponse response
	) {
		if (this.organizationAuthContextService == null || realm == null) {
			return null;
		}
		ResolvedOrganizationAuthContext orgContext = this.organizationAuthContextService.resolve(realm, request);
		if (orgContext.status() == ResolvedOrganizationAuthContext.Status.NONE) {
			return null;
		}
		if (orgContext.isActive() && this.organizationAuthContextService.isMemberAllowed(realm, orgContext, userId)) {
			return null;
		}
		clearSecurityContext(request, response);
		this.organizationAuthContextService.clearPendingContext(request);
		if (this.auditLogService != null) {
			String resourceId = orgContext.organization() != null
					? orgContext.organization().publicId()
					: orgContext.pendingClientId();
			this.auditLogService.record(
					realm.id(),
					userId,
					username,
					AuditAction.LOGIN_FAILURE,
					"ORGANIZATION",
					resourceId,
					request.getRemoteAddr(),
					request.getHeader("User-Agent"),
					"reason=organization_access_denied"
			);
		}
		return new LoginCompletionResult(
				LoginCompletionResult.Status.DENIED,
				request.getContextPath() + "/realms/" + realmName + "/login?error=organization",
				null,
				false
		);
	}

	private void clearSecurityContext(HttpServletRequest request, HttpServletResponse response) {
		SecurityContextHolder.clearContext();
		this.securityContextRepository.saveContext(SecurityContextHolder.createEmptyContext(), request, response);
	}

	private ResolvedRedirect resolvePostLoginTargetUrl(
			Realm realm,
			Authentication authentication,
			HttpServletRequest request,
			HttpServletResponse response
	) {
		UUID realmId = realm != null
				? realm.id()
				: (authentication != null && authentication.getPrincipal() instanceof WardenUserDetails userDetails
						? userDetails.getRealmId()
						: null);
		if (realmId != null) {
			String validatedForwardAuthRedirect = this.realmForwardAuthService.validateReturnUrlForRealm(
					realmId,
					request.getParameter(FORWARD_AUTH_REDIRECT_PARAM)
			);
			if (validatedForwardAuthRedirect != null) {
				return new ResolvedRedirect(validatedForwardAuthRedirect, true);
			}
		}
		return new ResolvedRedirect(resolveSavedRequestOrDefault(authentication, realm, request, response), false);
	}

	private String resolveSavedRequestOrDefault(
			Authentication authentication,
			Realm resolvedRealm,
			HttpServletRequest request,
			HttpServletResponse response
	) {
		SavedRequest savedRequest = this.requestCache.getRequest(request, response);
		if (savedRequest != null) {
			this.requestCache.removeRequest(request, response);
			String safeRelativeTarget = SafeRedirectValidator.extractSafeRelativePathFromSavedRequest(
					savedRequest.getRedirectUrl(),
					request.getContextPath()
			);
			if (safeRelativeTarget != null) {
				return safeRelativeTarget;
			}
		}
		return resolveDefaultLandingPath(authentication, resolvedRealm, request.getContextPath());
	}

	private boolean isMfaRequiredForUser(Realm realm, UUID userId, List<String> roleNames) {
		if (this.adminAccessService != null) {
			return this.adminAccessService.isMfaRequiredForUser(realm, userId, roleNames);
		}
		return realm.isMfaRequiredForRoles(roleNames);
	}

	private String resolveDefaultLandingPath(
			Authentication authentication,
			Realm resolvedRealm,
			String contextPath
	) {
		String prefix = contextPath != null ? contextPath : "";
		if (isMasterAdmin(authentication, resolvedRealm)
				|| (this.adminAccessService != null && this.adminAccessService.hasAdminConsoleAccess(authentication))) {
			return SafeRedirectValidator.sanitizeRelativePath(prefix + "/admin", "/admin");
		}
		String realmSlug = resolveSessionRealmSlug(authentication, resolvedRealm);
		if (realmSlug != null) {
			return SafeRedirectValidator.sanitizeRelativePath(prefix + "/realms/" + realmSlug + "/account", "/");
		}
		return SafeRedirectValidator.sanitizeRelativePath(prefix + "/", "/");
	}

	private static void recordInteractiveAuthentication(HttpSession session, Instant authTime) {
		recordInteractiveAuthentication(session, authTime, List.of());
	}

	private static void recordInteractiveAuthentication(
			HttpSession session,
			Instant authTime,
			List<String> authMethods
	) {
		session.setAttribute(AUTH_TIME_SESSION_ATTRIBUTE, authTime);
		if (authMethods != null && !authMethods.isEmpty()) {
			session.setAttribute(AUTH_METHODS_SESSION_ATTRIBUTE, String.join(",", authMethods));
		}
		else {
			session.removeAttribute(AUTH_METHODS_SESSION_ATTRIBUTE);
		}
		Object pendingReauth = session.getAttribute(OIDC_REAUTH_PENDING_SESSION_ATTRIBUTE);
		if (pendingReauth instanceof String pendingKey && !pendingKey.isBlank()) {
			session.removeAttribute(OIDC_REAUTH_PENDING_SESSION_ATTRIBUTE);
			session.setAttribute(OIDC_REAUTH_SATISFIED_SESSION_ATTRIBUTE, pendingKey);
		}
	}

	private record ResolvedRedirect(String url, boolean external) {
	}

}
