package com.yigitucun.warden.mfa.application;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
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
import com.yigitucun.warden.mfa.domain.EmailMfaChallenge;
import com.yigitucun.warden.mfa.domain.MfaFactorType;
import com.yigitucun.warden.mfa.infrastructure.EmailMfaChallengeRepository;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

@Service
@Transactional(readOnly = true)
public class EmailMfaService {

	public static final long RESEND_COOLDOWN_SECONDS = 60;
	public static final int MAX_ATTEMPTS = 5;
	private static final int SALT_BYTES = 16;

	private final EmailMfaChallengeRepository challengeRepository;
	private final TotpMfaService totpMfaService;
	private final PasskeyEnrollmentQueryPort passkeyEnrollmentQueryPort;
	private final UserService userService;
	private final RealmSmtpService realmSmtpService;
	private final EmailTemplateService emailTemplateService;
	private final AuditLogService auditLogService;
	private final @Nullable MfaPolicyEvaluationPort mfaPolicyEvaluationPort;
	private final SecureRandom secureRandom;
	private final Clock clock;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;

	public EmailMfaService(
			EmailMfaChallengeRepository challengeRepository,
			TotpMfaService totpMfaService,
			PasskeyEnrollmentQueryPort passkeyEnrollmentQueryPort,
			UserService userService,
			RealmSmtpService realmSmtpService,
			EmailTemplateService emailTemplateService,
			AuditLogService auditLogService,
			PlatformTransactionManager transactionManager
	) {
		this(
				challengeRepository,
				totpMfaService,
				passkeyEnrollmentQueryPort,
				userService,
				realmSmtpService,
				emailTemplateService,
				auditLogService,
				null,
				new SecureRandom(),
				Clock.systemUTC(),
				transactionManager
		);
	}

	@Autowired
	public EmailMfaService(
			EmailMfaChallengeRepository challengeRepository,
			TotpMfaService totpMfaService,
			PasskeyEnrollmentQueryPort passkeyEnrollmentQueryPort,
			UserService userService,
			RealmSmtpService realmSmtpService,
			EmailTemplateService emailTemplateService,
			AuditLogService auditLogService,
			@Nullable MfaPolicyEvaluationPort mfaPolicyEvaluationPort,
			PlatformTransactionManager transactionManager
	) {
		this(
				challengeRepository,
				totpMfaService,
				passkeyEnrollmentQueryPort,
				userService,
				realmSmtpService,
				emailTemplateService,
				auditLogService,
				mfaPolicyEvaluationPort,
				new SecureRandom(),
				Clock.systemUTC(),
				transactionManager
		);
	}

	EmailMfaService(
			EmailMfaChallengeRepository challengeRepository,
			TotpMfaService totpMfaService,
			PasskeyEnrollmentQueryPort passkeyEnrollmentQueryPort,
			UserService userService,
			RealmSmtpService realmSmtpService,
			EmailTemplateService emailTemplateService,
			AuditLogService auditLogService,
			SecureRandom secureRandom,
			Clock clock
	) {
		this(
				challengeRepository,
				totpMfaService,
				passkeyEnrollmentQueryPort,
				userService,
				realmSmtpService,
				emailTemplateService,
				auditLogService,
				null,
				secureRandom,
				clock,
				null
		);
	}

	EmailMfaService(
			EmailMfaChallengeRepository challengeRepository,
			TotpMfaService totpMfaService,
			PasskeyEnrollmentQueryPort passkeyEnrollmentQueryPort,
			UserService userService,
			RealmSmtpService realmSmtpService,
			EmailTemplateService emailTemplateService,
			AuditLogService auditLogService,
			SecureRandom secureRandom,
			Clock clock,
			PlatformTransactionManager transactionManager
	) {
		this(
				challengeRepository,
				totpMfaService,
				passkeyEnrollmentQueryPort,
				userService,
				realmSmtpService,
				emailTemplateService,
				auditLogService,
				null,
				secureRandom,
				clock,
				transactionManager
		);
	}

	EmailMfaService(
			EmailMfaChallengeRepository challengeRepository,
			TotpMfaService totpMfaService,
			PasskeyEnrollmentQueryPort passkeyEnrollmentQueryPort,
			UserService userService,
			RealmSmtpService realmSmtpService,
			EmailTemplateService emailTemplateService,
			AuditLogService auditLogService,
			@Nullable MfaPolicyEvaluationPort mfaPolicyEvaluationPort,
			SecureRandom secureRandom,
			Clock clock,
			PlatformTransactionManager transactionManager
	) {
		this.challengeRepository = challengeRepository;
		this.totpMfaService = totpMfaService;
		this.passkeyEnrollmentQueryPort = passkeyEnrollmentQueryPort;
		this.userService = userService;
		this.realmSmtpService = realmSmtpService;
		this.emailTemplateService = emailTemplateService;
		this.auditLogService = auditLogService;
		this.mfaPolicyEvaluationPort = mfaPolicyEvaluationPort;
		this.secureRandom = secureRandom;
		this.clock = clock;
		if (transactionManager != null) {
			TransactionTemplate readTemplate = new TransactionTemplate(transactionManager);
			readTemplate.setReadOnly(true);
			this.readTx = readTemplate;
			this.writeTx = new TransactionTemplate(transactionManager);
		}
		else {
			this.readTx = TransactionOperations.withoutTransaction();
			this.writeTx = TransactionOperations.withoutTransaction();
		}
	}

	public boolean isEmailMfaUsable(Realm realm, User user) {
		return isUsableForUser(realm, user);
	}

	/**
	 * Pure usability check for Email MFA shared across MFA enforcement and passkey removal
	 * without introducing a Spring bean cycle between {@link EmailMfaService} and the {@code passkey} module.
	 */
	public static boolean isUsableForUser(Realm realm, User user) {
		return realm != null
				&& user != null
				&& realm.id() != null
				&& realm.id().equals(user.realmId())
				&& realm.emailMfaEnabled()
				&& user.emailMfaEnabled()
				&& user.emailVerified()
				&& user.email() != null
				&& !user.email().isBlank();
	}

	public boolean isEmailMfaUsable(Realm realm, UUID userId) {
		if (realm == null || realm.id() == null || userId == null || !realm.emailMfaEnabled()) {
			return false;
		}
		return this.userService.findById(realm.id(), userId)
				.map(user -> isEmailMfaUsable(realm, user))
				.orElse(false);
	}

	public boolean hasAnyEnrolledMfaFactor(Realm realm, UUID userId) {
		if (realm == null || realm.id() == null || userId == null) {
			return false;
		}
		if (realm.totpMfaEnabled() && this.totpMfaService.isMfaEnabled(realm.id(), userId)) {
			return true;
		}
		if (isEmailMfaUsable(realm, userId)) {
			return true;
		}
		return realm.isWebAuthnMfaUsable()
				&& this.passkeyEnrollmentQueryPort != null
				&& this.passkeyEnrollmentQueryPort.hasPasskeys(realm.id(), userId);
	}

	public boolean hasAnyEnrolledMfaFactor(Realm realm, User user) {
		if (realm == null || user == null || realm.id() == null || !realm.id().equals(user.realmId())) {
			return false;
		}
		if (realm.totpMfaEnabled() && this.totpMfaService.isMfaEnabled(realm.id(), user.id())) {
			return true;
		}
		if (isEmailMfaUsable(realm, user)) {
			return true;
		}
		return realm.isWebAuthnMfaUsable()
				&& this.passkeyEnrollmentQueryPort != null
				&& this.passkeyEnrollmentQueryPort.hasPasskeys(realm.id(), user.id());
	}

	public boolean hasOtherEnrolledMfaFactorExcluding(Realm realm, User user, MfaFactorType excluded) {
		if (realm == null || user == null || realm.id() == null || !realm.id().equals(user.realmId())) {
			return false;
		}
		if (excluded != MfaFactorType.TOTP
				&& realm.totpMfaEnabled()
				&& this.totpMfaService.isMfaEnabled(realm.id(), user.id())) {
			return true;
		}
		if (excluded != MfaFactorType.EMAIL && isEmailMfaUsable(realm, user)) {
			return true;
		}
		return excluded != MfaFactorType.WEBAUTHN
				&& realm.isWebAuthnMfaUsable()
				&& this.passkeyEnrollmentQueryPort != null
				&& this.passkeyEnrollmentQueryPort.hasPasskeys(realm.id(), user.id());
	}

	public boolean hasActiveUnexpiredChallenge(UUID realmId, UUID userId) {
		requireIds(realmId, userId);
		Instant now = now();
		return this.challengeRepository.findLatestActive(realmId, userId)
				.map(challenge -> challenge.isUsable(now))
				.orElse(false);
	}

	public long cooldownRemainingSeconds(UUID realmId, UUID userId) {
		requireIds(realmId, userId);
		Instant now = now();
		Optional<EmailMfaChallenge> latest = this.challengeRepository.findLatest(realmId, userId);
		if (latest.isEmpty()) {
			return 0;
		}
		return computeCooldownRemainingSeconds(latest.get().lastSentAt(), now);
	}

	@Transactional(propagation = org.springframework.transaction.annotation.Propagation.NOT_SUPPORTED)
	public EmailMfaSendResult sendChallenge(Realm realm, User user, String ip, String userAgent) {
		if (!isEmailMfaUsable(realm, user)) {
			throw new IllegalStateException("Email MFA is not available for this user");
		}
		Instant now = now();
		String maskedEmail = maskEmail(user.email());

		long cooldownRemaining = this.readTx.execute(status -> {
			if (!this.realmSmtpService.getOrDefaults(realm.id()).enabled()) {
				throw new EmailDeliveryException("Email provider is not enabled for this realm");
			}
			Optional<EmailMfaChallenge> latestOpt = this.challengeRepository.findLatest(realm.id(), user.id());
			if (latestOpt.isPresent()) {
				return computeCooldownRemainingSeconds(latestOpt.get().lastSentAt(), now);
			}
			return 0L;
		});
		if (cooldownRemaining > 0) {
			return new EmailMfaSendResult(EmailMfaSendResult.Status.COOLDOWN, cooldownRemaining, maskedEmail);
		}

		int codeLength = Math.clamp(
				realm.emailMfaCodeLength(),
				Realm.MIN_EMAIL_MFA_CODE_LENGTH,
				Realm.MAX_EMAIL_MFA_CODE_LENGTH
		);
		int lifetimeMinutes = Math.clamp(
				realm.emailMfaCodeLifetimeMinutes(),
				Realm.MIN_EMAIL_MFA_CODE_LIFETIME_MINUTES,
				Realm.MAX_EMAIL_MFA_CODE_LIFETIME_MINUTES
		);

		String code = generateNumericCode(codeLength);
		String salt = generateSaltHex();
		String codeHash = hashCode(salt, code);
		Instant expiresAt = now.plusSeconds(lifetimeMinutes * 60L);

		// Send email outside any DB transaction so slow SMTP/HTTP I/O never holds a HikariCP connection.
		this.emailTemplateService.sendTransactionalEmailOrThrow(
				realm,
				EmailTemplateKey.EMAIL_MFA_CODE,
				EmailRecipient.fromUser(user),
				null,
				Map.of(
						"code", code,
						"code_lifetime_minutes", Integer.toString(lifetimeMinutes)
				)
		);

		this.writeTx.executeWithoutResult(status -> {
			this.challengeRepository.invalidateOpenChallenges(realm.id(), user.id(), now);
			this.challengeRepository.insert(new EmailMfaChallenge(
					null,
					realm.id(),
					user.id(),
					codeHash,
					salt,
					0,
					MAX_ATTEMPTS,
					expiresAt,
					null,
					now,
					now
			));
			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.EMAIL_MFA_CHALLENGE_SENT,
					"USER",
					user.id().toString(),
					ip,
					userAgent,
					"factor=email"
			);
		});

		return new EmailMfaSendResult(EmailMfaSendResult.Status.SENT, RESEND_COOLDOWN_SECONDS, maskedEmail);
	}

	@Transactional
	public boolean verifyChallenge(Realm realm, User user, String submittedCode, String ip, String userAgent) {
		if (!isEmailMfaUsable(realm, user)) {
			return false;
		}
		if (submittedCode == null || submittedCode.isBlank()) {
			return false;
		}

		Instant now = now();
		Optional<EmailMfaChallenge> challengeOpt = this.challengeRepository.findLatestActive(realm.id(), user.id());
		if (challengeOpt.isEmpty()) {
			recordFailureAudit(realm, user, ip, userAgent, "factor=email,reason=no_active_challenge");
			return false;
		}

		EmailMfaChallenge challenge = challengeOpt.get();
		if (challenge.isExpired(now) || challenge.isExhausted()) {
			this.challengeRepository.invalidateOpenChallenges(realm.id(), user.id(), now);
			recordFailureAudit(realm, user, ip, userAgent, "factor=email,reason=expired_or_exhausted");
			return false;
		}

		String trimmed = submittedCode.trim();
		String computedHash = hashCode(challenge.salt(), trimmed);
		boolean matches = MessageDigest.isEqual(
				computedHash.getBytes(StandardCharsets.UTF_8),
				challenge.codeHash().getBytes(StandardCharsets.UTF_8)
		);

		if (matches) {
			boolean consumed = this.challengeRepository.consumeIfValid(realm.id(), challenge.id(), now);
			if (consumed) {
				this.auditLogService.record(
						realm.id(),
						user.id(),
						user.username(),
						AuditAction.EMAIL_MFA_VERIFIED,
						"USER",
						user.id().toString(),
						ip,
						userAgent,
						"factor=email"
				);
				return true;
			}
			recordFailureAudit(realm, user, ip, userAgent, "factor=email,reason=already_consumed");
			return false;
		}

		this.challengeRepository.incrementAttemptsAndInvalidateIfExhausted(realm.id(), challenge.id(), now);
		recordFailureAudit(realm, user, ip, userAgent, "factor=email,reason=invalid_code");
		return false;
	}

	@Transactional
	public User enableForUser(Realm realm, User user, String ip, String userAgent) {
		if (realm == null || user == null || realm.id() == null || !realm.id().equals(user.realmId())) {
			throw new IllegalArgumentException("Valid realm and user are required");
		}
		if (!realm.emailMfaEnabled()) {
			throw new IllegalStateException("Email MFA is not enabled for this realm");
		}
		if (user.email() == null || user.email().isBlank() || !user.emailVerified()) {
			throw new IllegalStateException("Verified email address is required for Email MFA");
		}
		User updated = this.userService.setEmailMfaEnabled(realm.id(), user.id(), true);
		this.auditLogService.record(
				realm.id(),
				updated.id(),
				updated.username(),
				AuditAction.EMAIL_MFA_ENROLLED,
				"USER",
				updated.id().toString(),
				ip,
				userAgent,
				"factor=email"
		);
		return updated;
	}

	@Transactional
	public User disableForUser(Realm realm, User user, String ip, String userAgent) {
		if (realm == null || user == null || realm.id() == null || !realm.id().equals(user.realmId())) {
			throw new IllegalArgumentException("Valid realm and user are required");
		}
		if (isMfaMandatoryForUser(realm, user.id()) && !hasOtherEnrolledMfaFactorExcluding(realm, user, MfaFactorType.EMAIL)) {
			throw new IllegalStateException("Cannot disable your last remaining MFA factor while MFA is required");
		}
		User updated = this.userService.setEmailMfaEnabled(realm.id(), user.id(), false);
		this.challengeRepository.invalidateOpenChallenges(realm.id(), user.id(), now());
		this.auditLogService.record(
				realm.id(),
				updated.id(),
				updated.username(),
				AuditAction.EMAIL_MFA_DISABLED,
				"USER",
				updated.id().toString(),
				ip,
				userAgent,
				"factor=email"
		);
		return updated;
	}

	@Transactional
	public User resetForUserByAdmin(UUID realmId, UUID userId) {
		requireIds(realmId, userId);
		User updated = this.userService.setEmailMfaEnabled(realmId, userId, false);
		this.challengeRepository.invalidateOpenChallenges(realmId, userId, now());
		return updated;
	}

	private boolean isMfaMandatoryForUser(Realm realm, UUID userId) {
		return this.mfaPolicyEvaluationPort != null
				? this.mfaPolicyEvaluationPort.isMfaRequiredForUser(realm, userId)
				: realm.isMfaAlwaysRequired();
	}

	public static String maskEmail(String email) {
		if (email == null || email.isBlank()) {
			return "";
		}
		String trimmed = email.trim();
		int at = trimmed.indexOf('@');
		if (at <= 0 || at >= trimmed.length() - 1) {
			return "***";
		}
		String local = trimmed.substring(0, at);
		String domain = trimmed.substring(at);
		if (local.length() == 1) {
			return "*" + domain;
		}
		return local.charAt(0) + "***" + domain;
	}

	static String hashCode(String salt, String code) {
		return sha256Hex(salt + ":" + code);
	}

	private String generateNumericCode(int length) {
		StringBuilder sb = new StringBuilder(length);
		for (int i = 0; i < length; i++) {
			sb.append(this.secureRandom.nextInt(10));
		}
		return sb.toString();
	}

	private String generateSaltHex() {
		byte[] bytes = new byte[SALT_BYTES];
		this.secureRandom.nextBytes(bytes);
		return HexFormat.of().formatHex(bytes);
	}

	private void recordFailureAudit(Realm realm, User user, String ip, String userAgent, String details) {
		this.auditLogService.record(
				realm.id(),
				user.id(),
				user.username(),
				AuditAction.EMAIL_MFA_FAILED,
				"USER",
				user.id().toString(),
				ip,
				userAgent,
				details
		);
	}

	private static long computeCooldownRemainingSeconds(Instant lastSentAt, Instant now) {
		Instant cooldownUntil = lastSentAt.plusSeconds(RESEND_COOLDOWN_SECONDS);
		long remainingMillis = Duration.between(now, cooldownUntil).toMillis();
		if (remainingMillis <= 0) {
			return 0;
		}
		return (remainingMillis + 999) / 1000;
	}

	private static String sha256Hex(String input) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
			return HexFormat.of().formatHex(hash);
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-256 not available", ex);
		}
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static void requireIds(UUID realmId, UUID userId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		if (userId == null) {
			throw new IllegalArgumentException("User ID must not be null");
		}
	}

}
