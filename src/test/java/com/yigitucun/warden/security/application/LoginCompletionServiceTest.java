package com.yigitucun.warden.security.application;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.MfaCompletionMethod;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.HttpSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class LoginCompletionServiceTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-12-23T12:00:00Z");

	@Mock
	private RealmService realmService;

	@Mock
	private UserService userService;

	@Mock
	private GroupService groupService;

	@Mock
	private UserSessionService userSessionService;

	@Mock
	private TotpMfaService totpMfaService;

	@Mock
	private RealmForwardAuthService realmForwardAuthService;

	@Mock
	private RequestCache requestCache;

	private LoginCompletionService service;
	private Realm realm;
	private User user;

	@BeforeEach
	void setUp() {
		this.service = new LoginCompletionService(
				this.realmService,
				this.userService,
				this.groupService,
				this.userSessionService,
				this.totpMfaService,
				this.realmForwardAuthService,
				new HttpSessionSecurityContextRepository(),
				this.requestCache,
				Clock.fixed(FIXED_NOW, ZoneOffset.UTC)
		);
		this.realm = new Realm(UUID.randomUUID(), "acme", "Acme Corp", true, FIXED_NOW, FIXED_NOW);
		this.user = new User(
				UUID.randomUUID(), this.realm.id(), "alice", "alice@acme.test",
				"Alice", "Smith", true, true, 0, null, FIXED_NOW, FIXED_NOW
		);
	}

	@AfterEach
	void tearDown() {
		SecurityContextHolder.clearContext();
	}

	@Test
	void completeUserLoginRotatesSessionRecordsSessionAndPrefersValidatedForwardAuthRedirect() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setRemoteAddr("198.51.100.10");
		request.addHeader("User-Agent", "WardenTest/1.0");
		request.setParameter(LoginCompletionService.FORWARD_AUTH_REDIRECT_PARAM, "https://grafana.acme.test/dash");
		String originalSessionId = request.getSession(true).getId();
		MockHttpServletResponse response = new MockHttpServletResponse();

		when(this.totpMfaService.isMfaEnabled(this.realm.id(), this.user.id())).thenReturn(false);
		when(this.groupService.findEffectiveRoleNamesByUser(this.realm.id(), this.user.id()))
				.thenReturn(List.of("USER", "ADMIN"));
		when(this.realmForwardAuthService.validateReturnUrlForRealm(this.realm.id(), "https://grafana.acme.test/dash"))
				.thenReturn("https://grafana.acme.test/dash");

		LoginCompletionResult result = this.service.completeUserLogin(
				this.realm, this.user, false, true, request, response);

		assertThat(result.status()).isEqualTo(LoginCompletionResult.Status.AUTHENTICATED);
		assertThat(result.targetUrl()).isEqualTo("https://grafana.acme.test/dash");
		assertThat(result.authentication()).isNotNull();
		assertThat(SecurityContextHolder.getContext().getAuthentication()).isEqualTo(result.authentication());

		String rotatedSessionId = request.getSession(false).getId();
		assertThat(rotatedSessionId).isNotEqualTo(originalSessionId);
		verify(this.userService, never()).resetFailedLoginAttempts(any(), any());
		verify(this.userSessionService).recordSession(
				this.realm.id(), this.user.id(), rotatedSessionId, "198.51.100.10", "WardenTest/1.0");
	}

	@Test
	void completeUserLoginResetsFailedLoginAttemptsOnlyWhenUserHasFailedState() {
		User userWithFailures = this.user.withLoginFailure(3, null, FIXED_NOW);
		MockHttpServletRequest request = new MockHttpServletRequest();
		MockHttpServletResponse response = new MockHttpServletResponse();

		when(this.totpMfaService.isMfaEnabled(this.realm.id(), userWithFailures.id())).thenReturn(false);
		when(this.groupService.findEffectiveRoleNamesByUser(this.realm.id(), userWithFailures.id()))
				.thenReturn(List.of("USER"));

		this.service.completeUserLogin(this.realm, userWithFailures, false, true, request, response);

		verify(this.userService).resetFailedLoginAttempts(this.realm.id(), userWithFailures.id());
	}

	@Test
	void completeUserLoginRequiresMfaWhenTotpEnabledAndNotYetSatisfied() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		String originalSessionId = request.getSession(true).getId();
		MockHttpServletResponse response = new MockHttpServletResponse();

		when(this.totpMfaService.isMfaEnabled(this.realm.id(), this.user.id())).thenReturn(true);

		LoginCompletionResult result = this.service.completeUserLogin(
				this.realm, this.user, false, true, request, response);

		assertThat(result.status()).isEqualTo(LoginCompletionResult.Status.MFA_REQUIRED);
		assertThat(result.isMfaPending()).isTrue();
		assertThat(result.targetUrl()).isEqualTo("/realms/acme/login/mfa");
		assertThat(result.authentication()).isNull();
		assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();

		HttpSession session = request.getSession(false);
		assertThat(session.getId()).isNotEqualTo(originalSessionId);
		PendingMfaAuthentication pending = (PendingMfaAuthentication) session.getAttribute(
				PendingMfaAuthentication.SESSION_ATTRIBUTE);
		assertThat(pending).isNotNull();
		assertThat(pending.userId()).isEqualTo(this.user.id());
		verify(this.userSessionService, never()).recordSession(any(), any(), any(), any(), any());
	}

	@Test
	void completeUserLoginSkipsMfaWhenAlreadySatisfiedAndConsumesSavedRequest() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		MockHttpServletResponse response = new MockHttpServletResponse();
		SavedRequest savedRequest = mock(SavedRequest.class);
		when(savedRequest.getRedirectUrl()).thenReturn("http://localhost/realms/acme/oauth2/authorize?client_id=app");
		when(this.requestCache.getRequest(request, response)).thenReturn(savedRequest);
		when(this.groupService.findEffectiveRoleNamesByUser(this.realm.id(), this.user.id()))
				.thenReturn(List.of("USER"));

		LoginCompletionResult result = this.service.completeUserLogin(
				this.realm, this.user, true, false, request, response);

		assertThat(result.status()).isEqualTo(LoginCompletionResult.Status.AUTHENTICATED);
		assertThat(result.targetUrl()).isEqualTo("/realms/acme/oauth2/authorize?client_id=app");
		assertThat(result.externalRedirect()).isFalse();
		verify(this.totpMfaService, never()).isMfaEnabled(any(), any());
		verify(this.requestCache).removeRequest(request, response);
	}

	@Test
	void completeUserLoginStripsSpoofedHostFromSavedRequestAndRejectsMaliciousSavedPaths() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		MockHttpServletResponse response = new MockHttpServletResponse();
		SavedRequest spoofedHostRequest = mock(SavedRequest.class);
		when(spoofedHostRequest.getRedirectUrl()).thenReturn("https://evil.example/realms/acme/account?tab=security");
		when(this.requestCache.getRequest(request, response)).thenReturn(spoofedHostRequest);
		when(this.groupService.findEffectiveRoleNamesByUser(this.realm.id(), this.user.id()))
				.thenReturn(List.of("USER"));

		LoginCompletionResult strippedResult = this.service.completeUserLogin(
				this.realm, this.user, true, false, request, response);

		assertThat(strippedResult.targetUrl()).isEqualTo("/realms/acme/account?tab=security");
		assertThat(strippedResult.externalRedirect()).isFalse();

		SavedRequest protocolRelativeRequest = mock(SavedRequest.class);
		when(protocolRelativeRequest.getRedirectUrl()).thenReturn("//evil.example/phish");
		when(this.requestCache.getRequest(request, response)).thenReturn(protocolRelativeRequest);

		LoginCompletionResult fallbackResult = this.service.completeUserLogin(
				this.realm, this.user, true, false, request, response);

		assertThat(fallbackResult.targetUrl()).isEqualTo("/realms/acme/account");
		assertThat(fallbackResult.externalRedirect()).isFalse();
	}

	@Test
	void completeUserLoginRedirectsToMfaEnrollmentWhenRealmRequiresMfa() {
		Realm mfaRequiredRealm = new Realm(
				this.realm.id(), this.realm.name(), this.realm.displayName(), true,
				8, false, false, false, false,
				true, 5, 900,
				false, false, true,
				true, FIXED_NOW, FIXED_NOW
		);
		MockHttpServletRequest request = new MockHttpServletRequest();
		MockHttpServletResponse response = new MockHttpServletResponse();

		when(this.totpMfaService.isMfaEnabled(mfaRequiredRealm.id(), this.user.id())).thenReturn(false);
		when(this.groupService.findEffectiveRoleNamesByUser(mfaRequiredRealm.id(), this.user.id()))
				.thenReturn(List.of());

		LoginCompletionResult result = this.service.completeUserLogin(
				mfaRequiredRealm, this.user, false, true, request, response);

		assertThat(result.status()).isEqualTo(LoginCompletionResult.Status.MFA_ENROLLMENT_REQUIRED);
		assertThat(result.targetUrl()).isEqualTo("/realms/acme/account/security?mfaRequired");
		verify(this.userSessionService).recordSession(eq(mfaRequiredRealm.id()), eq(this.user.id()), any(), any(), any());
	}

	@Test
	void completeFormLoginHandlesMfaPendingAndDefaultFallbackTarget() {
		WardenUserDetails details = new WardenUserDetails(
				this.realm.id(), this.user.id(), this.user.username(), null, true, true, List.of("USER"));
		Authentication auth = UsernamePasswordAuthenticationToken.authenticated(details, null, details.getAuthorities());

		MockHttpServletRequest request = new MockHttpServletRequest();
		request.getSession(true);
		MockHttpServletResponse response = new MockHttpServletResponse();

		when(this.realmService.findById(this.realm.id())).thenReturn(Optional.of(this.realm));
		when(this.totpMfaService.isMfaEnabled(this.realm.id(), this.user.id())).thenReturn(false);

		LoginCompletionResult result = this.service.completeFormLogin(auth, request, response);

		assertThat(result.status()).isEqualTo(LoginCompletionResult.Status.AUTHENTICATED);
		assertThat(result.targetUrl()).isEqualTo("/realms/acme/account");
		verify(this.userSessionService).recordSession(
				eq(this.realm.id()), eq(this.user.id()), eq(request.getSession(false).getId()), any(), any());
	}

	@Test
	void completeFormLoginRedirectsMasterAdminToAdminConsoleByDefault() {
		Realm masterRealm = new Realm(UUID.randomUUID(), Realm.MASTER_NAME, "Master", true, FIXED_NOW, FIXED_NOW);
		WardenUserDetails adminDetails = new WardenUserDetails(
				masterRealm.id(), UUID.randomUUID(), "admin", null, true, true, List.of("ADMIN"));
		Authentication auth = UsernamePasswordAuthenticationToken.authenticated(
				adminDetails, null, adminDetails.getAuthorities());

		MockHttpServletRequest request = new MockHttpServletRequest();
		request.getSession(true);
		MockHttpServletResponse response = new MockHttpServletResponse();

		when(this.realmService.findById(masterRealm.id())).thenReturn(Optional.of(masterRealm));
		when(this.totpMfaService.isMfaEnabled(masterRealm.id(), adminDetails.getUserId())).thenReturn(false);

		LoginCompletionResult result = this.service.completeFormLogin(auth, request, response);

		assertThat(result.status()).isEqualTo(LoginCompletionResult.Status.AUTHENTICATED);
		assertThat(result.targetUrl()).isEqualTo("/admin");
	}

	@Test
	void resolveAuthMethodsCoversAllPrimaryAndSecondFactorCombinationsAndDeduplicates() {
		// Null primary edge cases
		assertThat(LoginCompletionService.resolveAuthMethods(null, null)).isEmpty();
		assertThat(LoginCompletionService.resolveAuthMethods(null, MfaCompletionMethod.TOTP))
				.containsExactly("otp", "mfa");

		// Primary-only (no second factor)
		assertThat(LoginCompletionService.resolveAuthMethods(
				PendingMfaAuthentication.PrimaryAuthMethod.PASSWORD, null)).containsExactly("pwd");
		assertThat(LoginCompletionService.resolveAuthMethods(
				PendingMfaAuthentication.PrimaryAuthMethod.EMAIL_OTP, null)).containsExactly("otp");
		assertThat(LoginCompletionService.resolveAuthMethods(
				PendingMfaAuthentication.PrimaryAuthMethod.MAGIC_LINK, null)).containsExactly("otp");
		assertThat(LoginCompletionService.resolveAuthMethods(
				PendingMfaAuthentication.PrimaryAuthMethod.PASSKEY_NON_UV, null)).containsExactly("hwk");
		assertThat(LoginCompletionService.resolveAuthMethods(
				PendingMfaAuthentication.PrimaryAuthMethod.PASSKEY_UV, null)).containsExactly("hwk", "user", "mfa");
		assertThat(LoginCompletionService.resolveAuthMethods(
				PendingMfaAuthentication.PrimaryAuthMethod.FEDERATED_IDP, null)).containsExactly("fed");

		// PASSWORD x all second factors
		assertThat(LoginCompletionService.resolveAuthMethods(
				PendingMfaAuthentication.PrimaryAuthMethod.PASSWORD, MfaCompletionMethod.TOTP))
				.containsExactly("pwd", "otp", "mfa");
		assertThat(LoginCompletionService.resolveAuthMethods(
				PendingMfaAuthentication.PrimaryAuthMethod.PASSWORD, MfaCompletionMethod.EMAIL))
				.containsExactly("pwd", "otp", "mfa");
		assertThat(LoginCompletionService.resolveAuthMethods(
				PendingMfaAuthentication.PrimaryAuthMethod.PASSWORD, MfaCompletionMethod.WEBAUTHN))
				.containsExactly("pwd", "hwk", "mfa");
		assertThat(LoginCompletionService.resolveAuthMethods(
				PendingMfaAuthentication.PrimaryAuthMethod.PASSWORD, MfaCompletionMethod.WEBAUTHN_UV))
				.containsExactly("pwd", "hwk", "user", "mfa");
		assertThat(LoginCompletionService.resolveAuthMethods(
				PendingMfaAuthentication.PrimaryAuthMethod.PASSWORD, MfaCompletionMethod.RECOVERY_CODE))
				.containsExactly("pwd", "kba", "mfa");

		// Deduplication on overlapping methods
		assertThat(LoginCompletionService.resolveAuthMethods(
				PendingMfaAuthentication.PrimaryAuthMethod.EMAIL_OTP, MfaCompletionMethod.TOTP))
				.containsExactly("otp", "mfa");
		assertThat(LoginCompletionService.resolveAuthMethods(
				PendingMfaAuthentication.PrimaryAuthMethod.MAGIC_LINK, MfaCompletionMethod.EMAIL))
				.containsExactly("otp", "mfa");
		assertThat(LoginCompletionService.resolveAuthMethods(
				PendingMfaAuthentication.PrimaryAuthMethod.PASSKEY_NON_UV, MfaCompletionMethod.WEBAUTHN_UV))
				.containsExactly("hwk", "user", "mfa");
		assertThat(LoginCompletionService.resolveAuthMethods(
				PendingMfaAuthentication.PrimaryAuthMethod.PASSKEY_UV, MfaCompletionMethod.WEBAUTHN))
				.containsExactly("hwk", "user", "mfa");
		assertThat(LoginCompletionService.resolveAuthMethods(
				PendingMfaAuthentication.PrimaryAuthMethod.FEDERATED_IDP, MfaCompletionMethod.RECOVERY_CODE))
				.containsExactly("fed", "kba", "mfa");
	}

	@Test
	void completeLoginStoresPlainCommaSeparatedAmrStringInSession() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		MockHttpServletResponse response = new MockHttpServletResponse();
		when(this.groupService.findEffectiveRoleNamesByUser(this.realm.id(), this.user.id()))
				.thenReturn(List.of("USER"));

		this.service.completeUserLogin(
				this.realm,
				this.user,
				true,
				false,
				PendingMfaAuthentication.PrimaryAuthMethod.PASSWORD,
				null,
				MfaCompletionMethod.TOTP,
				request,
				response
		);

		Object stored = request.getSession(false).getAttribute(LoginCompletionService.AUTH_METHODS_SESSION_ATTRIBUTE);
		assertThat(stored).isInstanceOf(String.class).isEqualTo("pwd,otp,mfa");
	}

}
