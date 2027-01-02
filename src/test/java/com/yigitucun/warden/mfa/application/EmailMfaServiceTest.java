package com.yigitucun.warden.mfa.application;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailRecipient;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import com.yigitucun.warden.mfa.domain.EmailMfaChallenge;
import com.yigitucun.warden.mfa.domain.MfaFactorType;
import com.yigitucun.warden.mfa.infrastructure.EmailMfaChallengeRepository;
import com.yigitucun.warden.realm.domain.MfaPolicy;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class EmailMfaServiceTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-12-26T12:00:00Z");

	@Mock
	private EmailMfaChallengeRepository challengeRepository;

	@Mock
	private TotpMfaService totpMfaService;

	@Mock
	private PasskeyEnrollmentQueryPort passkeyEnrollmentQueryPort;

	@Mock
	private UserService userService;

	@Mock
	private RealmSmtpService realmSmtpService;

	@Mock
	private EmailTemplateService emailTemplateService;

	@Mock
	private AuditLogService auditLogService;

	private MutableClock clock;
	private EmailMfaService service;
	private Realm realm;
	private User verifiedUser;

	@BeforeEach
	void setUp() {
		this.clock = new MutableClock(FIXED_NOW);
		this.service = new EmailMfaService(
				this.challengeRepository,
				this.totpMfaService,
				this.passkeyEnrollmentQueryPort,
				this.userService,
				this.realmSmtpService,
				this.emailTemplateService,
				this.auditLogService,
				new SecureRandom(),
				this.clock
		);
		this.realm = new Realm(UUID.randomUUID(), "acme", "Acme Corp", true, FIXED_NOW, FIXED_NOW)
				.withEmailMfaConfig(true, 6, 5, FIXED_NOW);
		this.verifiedUser = new User(
				UUID.randomUUID(),
				this.realm.id(),
				"alice",
				"alice@acme.test",
				"Alice",
				"Smith",
				true,
				true,
				true,
				0,
				null,
				null,
				FIXED_NOW,
				FIXED_NOW
		);
	}

	@Test
	void maskEmailHandlesRegularSingleCharAndInvalidInputs() {
		assertThat(EmailMfaService.maskEmail("jane@example.com")).isEqualTo("j***@example.com");
		assertThat(EmailMfaService.maskEmail("a@b.com")).isEqualTo("*@b.com");
		assertThat(EmailMfaService.maskEmail("")).isEqualTo("");
		assertThat(EmailMfaService.maskEmail(null)).isEqualTo("");
		assertThat(EmailMfaService.maskEmail("not-an-email")).isEqualTo("***");
	}

	@Test
	void sendChallengeStoresSaltedHashInvalidatesOldChallengesAndNeverLogsOtp() {
		when(this.realmSmtpService.getOrDefaults(this.realm.id())).thenReturn(smtpSettings(this.realm.id(), true));
		when(this.challengeRepository.findLatest(this.realm.id(), this.verifiedUser.id())).thenReturn(Optional.empty());

		EmailMfaSendResult result = this.service.sendChallenge(this.realm, this.verifiedUser, "198.51.100.1", "TestUA");

		assertThat(result.status()).isEqualTo(EmailMfaSendResult.Status.SENT);
		assertThat(result.cooldownRemainingSeconds()).isEqualTo(EmailMfaService.RESEND_COOLDOWN_SECONDS);
		assertThat(result.maskedEmail()).isEqualTo("a***@acme.test");

		verify(this.challengeRepository).invalidateOpenChallenges(this.realm.id(), this.verifiedUser.id(), FIXED_NOW);

		ArgumentCaptor<EmailMfaChallenge> challengeCaptor = ArgumentCaptor.forClass(EmailMfaChallenge.class);
		verify(this.challengeRepository).insert(challengeCaptor.capture());
		EmailMfaChallenge stored = challengeCaptor.getValue();

		@SuppressWarnings("unchecked")
		ArgumentCaptor<Map<String, String>> varsCaptor = ArgumentCaptor.forClass(Map.class);
		verify(this.emailTemplateService).sendTransactionalEmailOrThrow(
				eq(this.realm),
				eq(EmailTemplateKey.EMAIL_MFA_CODE),
				any(EmailRecipient.class),
				isNull(),
				varsCaptor.capture()
		);
		String sentOtp = varsCaptor.getValue().get("code");
		assertThat(sentOtp).matches("^[0-9]{6}$");
		assertThat(varsCaptor.getValue().get("code_lifetime_minutes")).isEqualTo("5");

		assertThat(stored.salt()).hasSize(32).matches("^[0-9a-f]{32}$");
		assertThat(stored.codeHash())
				.hasSize(64)
				.doesNotContain(sentOtp)
				.isEqualTo(EmailMfaService.hashCode(stored.salt(), sentOtp));
		assertThat(stored.maxAttempts()).isEqualTo(EmailMfaService.MAX_ATTEMPTS);
		assertThat(stored.expiresAt()).isEqualTo(FIXED_NOW.plusSeconds(300));

		ArgumentCaptor<String> auditDetailsCaptor = ArgumentCaptor.forClass(String.class);
		verify(this.auditLogService).record(
				eq(this.realm.id()),
				eq(this.verifiedUser.id()),
				eq("alice"),
				eq(AuditAction.EMAIL_MFA_CHALLENGE_SENT),
				eq("USER"),
				eq(this.verifiedUser.id().toString()),
				eq("198.51.100.1"),
				eq("TestUA"),
				auditDetailsCaptor.capture()
		);
		assertThat(auditDetailsCaptor.getValue()).doesNotContain(sentOtp);
	}

	@Test
	void sendChallengeHonorsCustomCodeLengthWithZeroPadding() {
		Realm customRealm = this.realm.withEmailMfaConfig(true, 10, 15, FIXED_NOW);
		when(this.realmSmtpService.getOrDefaults(customRealm.id()))
				.thenReturn(smtpSettings(customRealm.id(), true));
		when(this.challengeRepository.findLatest(customRealm.id(), this.verifiedUser.id())).thenReturn(Optional.empty());

		this.service.sendChallenge(customRealm, this.verifiedUser, "127.0.0.1", "UA");

		@SuppressWarnings("unchecked")
		ArgumentCaptor<Map<String, String>> varsCaptor = ArgumentCaptor.forClass(Map.class);
		verify(this.emailTemplateService).sendTransactionalEmailOrThrow(
				eq(customRealm),
				eq(EmailTemplateKey.EMAIL_MFA_CODE),
				any(EmailRecipient.class),
				isNull(),
				varsCaptor.capture()
		);
		assertThat(varsCaptor.getValue().get("code")).matches("^[0-9]{10}$");
		assertThat(varsCaptor.getValue().get("code_lifetime_minutes")).isEqualTo("15");
	}

	@Test
	void sendChallengeReturnsCooldownWithin60Seconds() {
		when(this.realmSmtpService.getOrDefaults(this.realm.id()))
				.thenReturn(smtpSettings(this.realm.id(), true));
		EmailMfaChallenge recent = new EmailMfaChallenge(
				UUID.randomUUID(), this.realm.id(), this.verifiedUser.id(),
				"a".repeat(64), "b".repeat(32), 0, 5,
				FIXED_NOW.plusSeconds(300), null, FIXED_NOW.minusSeconds(20), FIXED_NOW.minusSeconds(20)
		);
		when(this.challengeRepository.findLatest(this.realm.id(), this.verifiedUser.id()))
				.thenReturn(Optional.of(recent));

		EmailMfaSendResult result = this.service.sendChallenge(this.realm, this.verifiedUser, "127.0.0.1", "UA");

		assertThat(result.status()).isEqualTo(EmailMfaSendResult.Status.COOLDOWN);
		assertThat(result.cooldownRemainingSeconds()).isEqualTo(40);
		verify(this.challengeRepository, never()).insert(any());
		verify(this.emailTemplateService, never()).sendTransactionalEmailOrThrow(any(), any(), any(), any(), any());
	}

	@Test
	void sendChallengePropagatesEmailDeliveryExceptionWithoutRecordingSentAudit() {
		when(this.realmSmtpService.getOrDefaults(this.realm.id()))
				.thenReturn(smtpSettings(this.realm.id(), true));
		when(this.challengeRepository.findLatest(this.realm.id(), this.verifiedUser.id())).thenReturn(Optional.empty());
		doThrow(new EmailDeliveryException("SMTP down"))
				.when(this.emailTemplateService)
				.sendTransactionalEmailOrThrow(any(), any(), any(), any(), any());

		assertThatThrownBy(() -> this.service.sendChallenge(this.realm, this.verifiedUser, "127.0.0.1", "UA"))
				.isInstanceOf(EmailDeliveryException.class);
		verify(this.auditLogService, never()).record(any(), any(), any(), eq(AuditAction.EMAIL_MFA_CHALLENGE_SENT), any(), any(), any(), any(), any());
	}

	@Test
	void sendChallengeRejectsUnverifiedUserAndDisabledProvider() {
		User unverified = this.verifiedUser.withEmailVerified(false, FIXED_NOW).withEmailMfaEnabled(true, FIXED_NOW);
		assertThatThrownBy(() -> this.service.sendChallenge(this.realm, unverified, "127.0.0.1", "UA"))
				.isInstanceOf(IllegalStateException.class);

		when(this.realmSmtpService.getOrDefaults(this.realm.id()))
				.thenReturn(smtpSettings(this.realm.id(), false));
		assertThatThrownBy(() -> this.service.sendChallenge(this.realm, this.verifiedUser, "127.0.0.1", "UA"))
				.isInstanceOf(EmailDeliveryException.class);
	}

	@Test
	void verifyChallengeConsumesValidCodeAndRejectsWrongOrExpiredCode() {
		String salt = "0123456789abcdef0123456789abcdef";
		String hash = EmailMfaService.hashCode(salt, "482910");
		EmailMfaChallenge active = new EmailMfaChallenge(
				UUID.randomUUID(), this.realm.id(), this.verifiedUser.id(),
				hash, salt, 0, 5,
				FIXED_NOW.plusSeconds(300), null, FIXED_NOW, FIXED_NOW
		);
		when(this.challengeRepository.findLatestActive(this.realm.id(), this.verifiedUser.id()))
				.thenReturn(Optional.of(active));

		// Wrong code increments attempts and records EMAIL_MFA_FAILED
		assertThat(this.service.verifyChallenge(this.realm, this.verifiedUser, "000000", "127.0.0.1", "UA")).isFalse();
		verify(this.challengeRepository).incrementAttemptsAndInvalidateIfExhausted(this.realm.id(), active.id(), FIXED_NOW);
		verify(this.auditLogService).record(
				eq(this.realm.id()), eq(this.verifiedUser.id()), eq("alice"),
				eq(AuditAction.EMAIL_MFA_FAILED), eq("USER"), eq(this.verifiedUser.id().toString()),
				eq("127.0.0.1"), eq("UA"), any()
		);

		// Matching code atomically consumes and records EMAIL_MFA_VERIFIED
		when(this.challengeRepository.consumeIfValid(this.realm.id(), active.id(), FIXED_NOW)).thenReturn(true);
		assertThat(this.service.verifyChallenge(this.realm, this.verifiedUser, "482910", "127.0.0.1", "UA")).isTrue();
		verify(this.auditLogService).record(
				eq(this.realm.id()), eq(this.verifiedUser.id()), eq("alice"),
				eq(AuditAction.EMAIL_MFA_VERIFIED), eq("USER"), eq(this.verifiedUser.id().toString()),
				eq("127.0.0.1"), eq("UA"), eq("factor=email")
		);

		// Expired challenge is invalidated and rejected
		this.clock.advanceSeconds(301);
		assertThat(this.service.verifyChallenge(this.realm, this.verifiedUser, "482910", "127.0.0.1", "UA")).isFalse();
		verify(this.challengeRepository).invalidateOpenChallenges(this.realm.id(), this.verifiedUser.id(), FIXED_NOW.plusSeconds(301));
	}

	@Test
	void disableForUserEnforcesLastFactorGuardWhenMfaPolicyAlways() {
		Realm alwaysRealm = this.realm.withMfaSettings(true, true, true, false, 30, MfaPolicy.ALWAYS, FIXED_NOW);
		when(this.totpMfaService.isMfaEnabled(alwaysRealm.id(), this.verifiedUser.id())).thenReturn(false);
		when(this.passkeyEnrollmentQueryPort.hasPasskeys(alwaysRealm.id(), this.verifiedUser.id())).thenReturn(false);

		assertThatThrownBy(() -> this.service.disableForUser(alwaysRealm, this.verifiedUser, "127.0.0.1", "UA"))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("last remaining MFA factor");
		verify(this.userService, never()).setEmailMfaEnabled(any(), any(), eq(false));

		// Allowed when TOTP is enrolled as another factor
		when(this.totpMfaService.isMfaEnabled(alwaysRealm.id(), this.verifiedUser.id())).thenReturn(true);
		User disabled = this.verifiedUser.withEmailMfaEnabled(false, FIXED_NOW);
		when(this.userService.setEmailMfaEnabled(alwaysRealm.id(), this.verifiedUser.id(), false)).thenReturn(disabled);

		User result = this.service.disableForUser(alwaysRealm, this.verifiedUser, "127.0.0.1", "UA");
		assertThat(result.emailMfaEnabled()).isFalse();
		verify(this.challengeRepository).invalidateOpenChallenges(alwaysRealm.id(), this.verifiedUser.id(), FIXED_NOW);
		verify(this.auditLogService).record(
				eq(alwaysRealm.id()), eq(this.verifiedUser.id()), eq("alice"),
				eq(AuditAction.EMAIL_MFA_DISABLED), eq("USER"), eq(this.verifiedUser.id().toString()),
				eq("127.0.0.1"), eq("UA"), eq("factor=email")
		);
	}

	@Test
	void disableForUserEnforcesLastFactorGuardForAdminsOnlyViaMfaPolicyPort() {
		MfaPolicyEvaluationPort policyPort = org.mockito.Mockito.mock(MfaPolicyEvaluationPort.class);
		EmailMfaService portService = new EmailMfaService(
				this.challengeRepository,
				this.totpMfaService,
				this.passkeyEnrollmentQueryPort,
				this.userService,
				this.realmSmtpService,
				this.emailTemplateService,
				this.auditLogService,
				policyPort,
				new SecureRandom(),
				this.clock,
				null
		);
		Realm adminsOnlyRealm = this.realm.withMfaSettings(true, true, true, false, 30, MfaPolicy.ADMINS_ONLY, FIXED_NOW);
		when(policyPort.isMfaRequiredForUser(adminsOnlyRealm, this.verifiedUser.id())).thenReturn(true);
		when(this.totpMfaService.isMfaEnabled(adminsOnlyRealm.id(), this.verifiedUser.id())).thenReturn(false);
		when(this.passkeyEnrollmentQueryPort.hasPasskeys(adminsOnlyRealm.id(), this.verifiedUser.id())).thenReturn(false);

		assertThatThrownBy(() -> portService.disableForUser(adminsOnlyRealm, this.verifiedUser, "127.0.0.1", "UA"))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("last remaining MFA factor");
		verify(this.userService, never()).setEmailMfaEnabled(any(), any(), eq(false));

		// Admin reset bypasses last-factor guard and invalidates open challenges
		User disabled = this.verifiedUser.withEmailMfaEnabled(false, FIXED_NOW);
		when(this.userService.setEmailMfaEnabled(adminsOnlyRealm.id(), this.verifiedUser.id(), false)).thenReturn(disabled);
		User resetResult = portService.resetForUserByAdmin(adminsOnlyRealm.id(), this.verifiedUser.id());
		assertThat(resetResult.emailMfaEnabled()).isFalse();
		verify(this.challengeRepository).invalidateOpenChallenges(adminsOnlyRealm.id(), this.verifiedUser.id(), FIXED_NOW);
	}

	@Test
	void hasOtherEnrolledFactorCountsPasskeysWhenEnabled() {
		Realm webauthnMfaRealm = this.realm.withMfaSettings(true, true, true, false, 30, MfaPolicy.NEVER, FIXED_NOW);
		when(this.totpMfaService.isMfaEnabled(webauthnMfaRealm.id(), this.verifiedUser.id())).thenReturn(false);
		when(this.passkeyEnrollmentQueryPort.hasPasskeys(webauthnMfaRealm.id(), this.verifiedUser.id())).thenReturn(true);

		assertThat(this.service.hasOtherEnrolledMfaFactorExcluding(webauthnMfaRealm, this.verifiedUser, MfaFactorType.EMAIL))
				.isTrue();

		Realm noWebauthnMfaRealm = this.realm.withMfaSettings(true, true, false, false, 30, MfaPolicy.NEVER, FIXED_NOW);
		assertThat(this.service.hasOtherEnrolledMfaFactorExcluding(noWebauthnMfaRealm, this.verifiedUser, MfaFactorType.EMAIL))
				.isFalse();

		Realm noPasskeysRealm = webauthnMfaRealm.withPasskeysEnabled(false, FIXED_NOW);
		assertThat(this.service.hasOtherEnrolledMfaFactorExcluding(noPasskeysRealm, this.verifiedUser, MfaFactorType.EMAIL))
				.isFalse();
	}

	private static RealmSmtpSettings smtpSettings(UUID realmId, boolean enabled) {
		return new RealmSmtpSettings(
				realmId,
				enabled,
				"smtp.test",
				587,
				"user",
				"encrypted",
				"no-reply@acme.test",
				"Acme Corp",
				true,
				false,
				FIXED_NOW
		);
	}

	private static final class MutableClock extends Clock {
		private Instant current;

		MutableClock(Instant initial) {
			this.current = initial;
		}

		void advanceSeconds(long seconds) {
			this.current = this.current.plusSeconds(seconds);
		}

		@Override
		public ZoneId getZone() {
			return ZoneOffset.UTC;
		}

		@Override
		public Clock withZone(ZoneId zone) {
			return this;
		}

		@Override
		public Instant instant() {
			return this.current;
		}
	}

}
