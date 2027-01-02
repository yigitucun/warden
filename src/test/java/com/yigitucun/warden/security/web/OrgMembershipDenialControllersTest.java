package com.yigitucun.warden.security.web;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.application.AltchaService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.application.SecurityEventRecorder;
import com.yigitucun.warden.attackprotection.application.TurnstileService;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.MfaChallengeOutcome;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.passkey.application.PasskeyAuthenticationResult;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.passkey.domain.PendingPasskeyChallenge;
import com.yigitucun.warden.passkey.domain.UserPasskey;
import com.yigitucun.warden.passwordless.application.PasswordlessAuthService;
import com.yigitucun.warden.passwordless.domain.PendingPasswordlessLogin;
import com.yigitucun.warden.passwordless.web.PasswordlessLoginController;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.application.LoginCompletionResult;
import com.yigitucun.warden.security.application.LoginCompletionService;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenLocalizer;
import com.yigitucun.warden.web.WardenPublicUrl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.ui.ConcurrentModel;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class OrgMembershipDenialControllersTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-12-31T12:00:00Z");

	@Mock
	private TotpMfaService totpMfaService;

	@Mock
	private EmailMfaService emailMfaService;

	@Mock
	private PasskeyService passkeyService;

	@Mock
	private TrustedDeviceService trustedDeviceService;

	@Mock
	private UserService userService;

	@Mock
	private LoginCompletionService loginCompletionService;

	@Mock
	private AuditLogService auditLogService;

	@Mock
	private AttackProtectionPolicyService attackProtectionPolicyService;

	@Mock
	private AttackProtectionSettingsService attackProtectionSettingsService;

	@Mock
	private SecurityEventRecorder securityEventRecorder;

	@Mock
	private OAuth2ClientService oauth2ClientService;

	@Mock
	private PasswordlessAuthService passwordlessAuthService;

	@Mock
	private TurnstileService turnstileService;

	@Mock
	private AltchaService altchaService;

	@Mock
	private WardenLocalizer localizer;

	private Realm realm;
	private User user;
	private MfaLoginController mfaController;
	private PasswordlessLoginController passwordlessController;

	@BeforeEach
	void setUp() {
		Realm base = new Realm(UUID.randomUUID(), "acme", "Acme Corp", true, FIXED_NOW, FIXED_NOW);
		this.realm = base
				.withMfaSettings(true, true, true, true, 30, base.mfaPolicy(), FIXED_NOW)
				.withEmailAuthSettings(true, false, true, true, FIXED_NOW);
		this.user = new User(
				UUID.randomUUID(), this.realm.id(), "bob", "bob@acme.test",
				"Bob", "Jones", true, true, 0, null, FIXED_NOW, FIXED_NOW
		);
		Clock clock = Clock.fixed(FIXED_NOW, ZoneOffset.UTC);
		this.mfaController = new MfaLoginController(
				this.totpMfaService,
				this.emailMfaService,
				this.passkeyService,
				this.trustedDeviceService,
				this.userService,
				this.loginCompletionService,
				this.auditLogService,
				this.attackProtectionPolicyService,
				this.securityEventRecorder,
				this.oauth2ClientService,
				JsonMapper.builder().build(),
				clock
		);
		this.passwordlessController = new PasswordlessLoginController(
				this.passwordlessAuthService,
				this.loginCompletionService,
				this.attackProtectionSettingsService,
				this.attackProtectionPolicyService,
				this.turnstileService,
				this.altchaService,
				this.auditLogService,
				this.securityEventRecorder,
				this.oauth2ClientService,
				this.localizer,
				new WardenPublicUrl("http://localhost:8080")
		);
	}

	@Test
	void mfaTotpVerificationDeniedByOrgNeverIssuesTrustedDeviceOrLogsLoginSuccess() throws Exception {
		MockHttpServletRequest request = new MockHttpServletRequest("POST", "/realms/acme/login/mfa");
		request.getSession(true).setAttribute(
				PendingMfaAuthentication.SESSION_ATTRIBUTE,
				PendingMfaAuthentication.create(this.realm.id(), this.realm.name(), this.user.id(), this.user.username(), FIXED_NOW)
		);
		MockHttpServletResponse response = new MockHttpServletResponse();

		when(this.userService.findById(this.realm.id(), this.user.id())).thenReturn(Optional.of(this.user));
		when(this.attackProtectionPolicyService.isAccountLocked(this.realm.id(), this.user)).thenReturn(false);
		when(this.totpMfaService.isMfaEnabled(this.realm.id(), this.user.id())).thenReturn(true);
		when(this.totpMfaService.verifyChallenge(this.realm.id(), this.user.id(), "123456", true))
				.thenReturn(MfaChallengeOutcome.TOTP_SUCCESS);
		when(this.loginCompletionService.completeUserLogin(
				eq(this.realm), eq(this.user), eq(true), eq(false),
				any(), any(), any(), any(), any()))
				.thenReturn(new LoginCompletionResult(
						LoginCompletionResult.Status.DENIED,
						"/realms/acme/login?error=organization",
						null,
						false
				));

		RealmContext.callWith(this.realm, () -> {
			this.mfaController.verifyMfa("totp", "123456", true, request, response);
			return null;
		});

		assertThat(response.getRedirectedUrl()).isEqualTo("/realms/acme/login?error=organization");
		verify(this.trustedDeviceService, never()).issueTrustedDevice(any(), any(), any(), any());
		verify(this.auditLogService, never()).record(
				any(), any(), any(), eq(AuditAction.LOGIN_SUCCESS), any(), any(), any(), any(), any());
		verify(this.securityEventRecorder, never()).recordEvent(
				any(), eq(SecurityEventType.LOGIN_SUCCESS), any(), any());
	}

	@Test
	void mfaWebAuthnVerificationDeniedByOrgReturns403AndNeverIssuesTrustedDeviceOrLoginSuccess() {
		MockHttpServletRequest request = new MockHttpServletRequest("POST", "/realms/acme/login/mfa/webauthn/verify");
		request.getSession(true).setAttribute(
				PendingMfaAuthentication.SESSION_ATTRIBUTE,
				PendingMfaAuthentication.create(this.realm.id(), this.realm.name(), this.user.id(), this.user.username(), FIXED_NOW)
		);
		PendingPasskeyChallenge challenge = PendingPasskeyChallenge.forAuthentication(
				new byte[PendingPasskeyChallenge.CHALLENGE_BYTE_LENGTH],
				this.realm.id(),
				this.user.id(),
				FIXED_NOW,
				false
		);
		request.getSession(false).setAttribute(PendingPasskeyChallenge.MFA_AUTHENTICATION_SESSION_ATTRIBUTE, challenge);
		MockHttpServletResponse response = new MockHttpServletResponse();

		when(this.userService.findById(this.realm.id(), this.user.id())).thenReturn(Optional.of(this.user));
		when(this.attackProtectionPolicyService.isAccountLocked(this.realm.id(), this.user)).thenReturn(false);
		when(this.passkeyService.completeAuthentication(eq(this.realm), eq(challenge), anyString()))
				.thenReturn(new PasskeyAuthenticationResult(this.user, mock(UserPasskey.class), true));
		when(this.loginCompletionService.completeUserLogin(
				eq(this.realm), eq(this.user), eq(true), eq(false),
				any(), any(), any(), any(), any()))
				.thenReturn(new LoginCompletionResult(
						LoginCompletionResult.Status.DENIED,
						"/realms/acme/login?error=organization",
						null,
						false
				));

		ResponseEntity<?> result = RealmContext.callWith(this.realm, () -> this.mfaController.webauthnMfaVerify(
				"{\"trustDevice\":true,\"credential\":{\"id\":\"cred-1\"}}", request, response));

		assertThat(result.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
		verify(this.trustedDeviceService, never()).issueTrustedDevice(any(), any(), any(), any());
		verify(this.auditLogService, never()).record(
				any(), any(), any(), eq(AuditAction.LOGIN_SUCCESS), any(), any(), any(), any(), any());
		verify(this.securityEventRecorder, never()).recordEvent(
				any(), eq(SecurityEventType.LOGIN_SUCCESS), any(), any());
	}

	@Test
	void passwordlessOtpAndMagicLinkDeniedByOrgNeverRecordLoginSuccess() throws Exception {
		// 1. Email OTP
		MockHttpServletRequest otpReq = new MockHttpServletRequest("POST", "/realms/acme/login/email/verify");
		otpReq.getSession(true).setAttribute(
				PendingPasswordlessLogin.SESSION_ATTRIBUTE,
				PendingPasswordlessLogin.create(
						this.realm.id(), this.realm.name(), this.user.email(), "b***@acme.test", Instant.now())
		);
		MockHttpServletResponse otpResp = new MockHttpServletResponse();

		when(this.passwordlessAuthService.verifyEmailOtpLogin(
				eq(this.realm), eq(this.user.email()), eq("654321"), any(), any()))
				.thenReturn(Optional.of(this.user));
		when(this.loginCompletionService.completeUserLogin(
				eq(this.realm), eq(this.user), anyBoolean(), anyBoolean(), any(), any(), any(), any()))
				.thenReturn(new LoginCompletionResult(
						LoginCompletionResult.Status.DENIED,
						"/realms/acme/login?error=organization",
						null,
						false
				));

		RealmContext.callWith(this.realm, () -> {
			this.passwordlessController.verifyOtpSubmit("654321", otpReq, otpResp);
			return null;
		});

		assertThat(otpResp.getRedirectedUrl()).isEqualTo("/realms/acme/login?error=organization");
		verify(this.auditLogService, never()).record(
				any(), any(), any(), eq(AuditAction.LOGIN_SUCCESS), any(), any(), any(), any(), any());
		verify(this.auditLogService, never()).record(
				any(), any(), any(), eq(AuditAction.PASSWORDLESS_LOGIN_SUCCESS), any(), any(), any(), any(), any());
		verify(this.securityEventRecorder, never()).recordEvent(
				any(), eq(SecurityEventType.LOGIN_SUCCESS), any(), any());

		// 2. Magic Link
		MockHttpServletRequest magicReq = new MockHttpServletRequest("POST", "/realms/acme/login/magic");
		MockHttpServletResponse magicResp = new MockHttpServletResponse();
		when(this.passwordlessAuthService.consumeMagicLinkLogin(eq(this.realm), eq("magic-tok"), any(), any()))
				.thenReturn(Optional.of(this.user));

		RealmContext.callWith(this.realm, () -> {
			this.passwordlessController.magicLinkConsume("magic-tok", magicReq, magicResp, new ConcurrentModel());
			return null;
		});

		assertThat(magicResp.getRedirectedUrl()).isEqualTo("/realms/acme/login?error=organization");
		verify(this.auditLogService, never()).record(
				any(), any(), any(), eq(AuditAction.LOGIN_SUCCESS), any(), any(), any(), any(), any());
		verify(this.auditLogService, never()).record(
				any(), any(), any(), eq(AuditAction.PASSWORDLESS_LOGIN_SUCCESS), any(), any(), any(), any(), any());
		verify(this.securityEventRecorder, never()).recordEvent(
				any(), eq(SecurityEventType.LOGIN_SUCCESS), any(), any());
	}

}
