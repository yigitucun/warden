package com.yigitucun.warden.passwordless.application;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.passwordless.domain.PasswordlessChallenge;
import com.yigitucun.warden.passwordless.domain.PasswordlessChallengePurpose;
import com.yigitucun.warden.passwordless.infrastructure.PasswordlessChallengeRepository;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenPublicUrl;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class PasswordlessAuthServiceRotationTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-12-30T12:00:00Z");
	private static final String OTP_SUBKEY_PURPOSE = "warden.passwordless.otp.hmac.v1";

	@Test
	void otpIssuedUnderK1VerifiesAfterRotatingActiveKeyToK2WithK1PreviousAndFailsAfterK1Removed() {
		byte[] masterKey1 = randomBytes(32);
		byte[] masterKey2 = randomBytes(32);

		KeyEncryptionService k1Only = KeyEncryptionService.fromKeyring("k1", masterKey1, Map.of());
		KeyEncryptionService k2WithK1 = KeyEncryptionService.fromKeyring("k2", masterKey2, Map.of("k1", masterKey1));
		KeyEncryptionService k2Only = KeyEncryptionService.fromKeyring("k2", masterKey2, Map.of());

		UUID realmId = UUID.randomUUID();
		UUID userId = UUID.randomUUID();
		Realm realm = new Realm(realmId, "acme", "Acme", true, FIXED_NOW, FIXED_NOW)
				.withEmailAuthSettings(true, true, true, true, FIXED_NOW);
		User user = new User(userId, realmId, "alice", "alice@acme.test", "Alice", "Smith", true, false, FIXED_NOW, FIXED_NOW);
		User verifiedUser = new User(userId, realmId, "alice", "alice@acme.test", "Alice", "Smith", true, true, FIXED_NOW, FIXED_NOW);

		PasswordlessChallengeRepository challengeRepository = mock(PasswordlessChallengeRepository.class);
		UserService userService = mock(UserService.class);
		RealmSmtpService realmSmtpService = mock(RealmSmtpService.class);
		EmailTemplateService emailTemplateService = mock(EmailTemplateService.class);
		AuditLogService auditLogService = mock(AuditLogService.class);
		WardenPublicUrl publicUrl = new WardenPublicUrl("https://auth.example.test");

		AtomicReference<PasswordlessChallenge> storedChallenge = new AtomicReference<>();
		when(challengeRepository.insert(any(PasswordlessChallenge.class))).thenAnswer(inv -> {
			PasswordlessChallenge input = inv.getArgument(0);
			PasswordlessChallenge persisted = new PasswordlessChallenge(
					UUID.randomUUID(),
					input.realmId(),
					input.userId(),
					input.purpose(),
					input.secretHash(),
					input.salt(),
					input.attemptCount(),
					input.maxAttempts(),
					input.expiresAt(),
					input.consumedAt(),
					input.lastSentAt(),
					input.createdAt()
			);
			storedChallenge.set(persisted);
			return persisted;
		});
		when(challengeRepository.findLatestActive(realmId, userId, PasswordlessChallengePurpose.EMAIL_VERIFICATION_CODE))
				.thenAnswer(inv -> Optional.ofNullable(storedChallenge.get()));
		when(challengeRepository.consumeIfValidReturning(eq(realmId), any(UUID.class), eq(FIXED_NOW)))
				.thenAnswer(inv -> Optional.ofNullable(storedChallenge.get()));
		when(userService.findByEmail(realmId, "alice@acme.test")).thenReturn(Optional.of(user));
		when(userService.setEmailVerified(realmId, userId, true)).thenReturn(verifiedUser);

		Clock fixedClock = Clock.fixed(FIXED_NOW, ZoneOffset.UTC);

		PasswordlessAuthService serviceK1 = new PasswordlessAuthService(
				challengeRepository, userService, realmSmtpService, emailTemplateService, auditLogService,
				null, k1Only.deriveVerificationSubkeys(OTP_SUBKEY_PURPOSE), publicUrl, new SecureRandom(), fixedClock, null
		);
		PasswordlessAuthService serviceK2WithK1 = new PasswordlessAuthService(
				challengeRepository, userService, realmSmtpService, emailTemplateService, auditLogService,
				null, k2WithK1.deriveVerificationSubkeys(OTP_SUBKEY_PURPOSE), publicUrl, new SecureRandom(), fixedClock, null
		);
		PasswordlessAuthService serviceK2Only = new PasswordlessAuthService(
				challengeRepository, userService, realmSmtpService, emailTemplateService, auditLogService,
				null, k2Only.deriveVerificationSubkeys(OTP_SUBKEY_PURPOSE), publicUrl, new SecureRandom(), fixedClock, null
		);

		// 1. Issue OTP under k1
		String codeFromK1 = serviceK1.issueVerificationCode(realm, user);
		assertThat(codeFromK1).matches("\\d{6}");

		// Wrong code fails even with multiple verification keys
		String wrongCode = "000000".equals(codeFromK1) ? "111111" : "000000";
		assertThat(serviceK2WithK1.verifyEmailCode(realm, "alice@acme.test", wrongCode, "127.0.0.1", "JUnit"))
				.isEmpty();
		verify(challengeRepository).incrementAttemptsAndInvalidateIfExhausted(realmId, storedChallenge.get().id(), FIXED_NOW);

		// Valid code issued under k1 verifies cleanly under k2 (active) + k1 (previous)
		assertThat(serviceK2WithK1.verifyEmailCode(realm, "alice@acme.test", codeFromK1, "127.0.0.1", "JUnit"))
				.contains(verifiedUser);

		// 2. Once k1 is removed from keyring, a k1-issued OTP no longer verifies on k2-only
		String anotherCodeFromK1 = serviceK1.issueVerificationCode(realm, user);
		assertThat(serviceK2Only.verifyEmailCode(realm, "alice@acme.test", anotherCodeFromK1, "127.0.0.1", "JUnit"))
				.isEmpty();

		// 3. New OTP issued under k2+k1 uses active k2 subkey and verifies on k2-only
		String codeFromK2 = serviceK2WithK1.issueVerificationCode(realm, user);
		assertThat(serviceK2Only.verifyEmailCode(realm, "alice@acme.test", codeFromK2, "127.0.0.1", "JUnit"))
				.contains(verifiedUser);

		// 4. LOGIN_EMAIL_OTP challenge hashed under k1 also verifies under k2+k1 and rejects under k2-only
		String salt = "0123456789abcdef0123456789abcdef";
		String loginOtp = "654321";
		String k1LoginHash = serviceK1.hashOtpCode(salt, realmId, userId, PasswordlessChallengePurpose.LOGIN_EMAIL_OTP, loginOtp);
		PasswordlessChallenge loginChallenge = new PasswordlessChallenge(
				UUID.randomUUID(),
				realmId,
				userId,
				PasswordlessChallengePurpose.LOGIN_EMAIL_OTP,
				k1LoginHash,
				salt,
				0,
				PasswordlessAuthService.MAX_ATTEMPTS,
				FIXED_NOW.plusSeconds(600),
				null,
				FIXED_NOW,
				FIXED_NOW
		);
		when(challengeRepository.findLatestActive(realmId, userId, PasswordlessChallengePurpose.LOGIN_EMAIL_OTP))
				.thenReturn(Optional.of(loginChallenge));
		when(challengeRepository.consumeIfValidReturning(realmId, loginChallenge.id(), FIXED_NOW))
				.thenReturn(Optional.of(loginChallenge));

		assertThat(serviceK2Only.verifyEmailOtpLogin(realm, "alice@acme.test", loginOtp, "127.0.0.1", "JUnit"))
				.isEmpty();
		assertThat(serviceK2WithK1.verifyEmailOtpLogin(realm, "alice@acme.test", loginOtp, "127.0.0.1", "JUnit"))
				.contains(verifiedUser);
	}

	private static byte[] randomBytes(int length) {
		byte[] bytes = new byte[length];
		new SecureRandom().nextBytes(bytes);
		return bytes;
	}

}
