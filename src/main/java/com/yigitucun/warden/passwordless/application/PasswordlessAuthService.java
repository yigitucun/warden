package com.yigitucun.warden.passwordless.application;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.yigitucun.warden.accesscontrol.application.EmailIdentifierNormalizer;
import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailRecipient;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.email.domain.RealmEmailTemplate;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.passwordless.domain.PasswordlessChallenge;
import com.yigitucun.warden.passwordless.domain.PasswordlessChallengePurpose;
import com.yigitucun.warden.passwordless.infrastructure.PasswordlessChallengeRepository;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenPublicUrl;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.util.UriComponentsBuilder;
import com.yigitucun.warden.passwordless.infrastructure.PasswordlessRuntimeHints;
import org.springframework.context.annotation.ImportRuntimeHints;

/**
 * Passwordless primary sign-in (Email OTP & Magic Link) and sign-up email verification OTP service.
 *
 * <p>Security properties:
 * <ul>
 *   <li>Never auto-creates users (preserves {@code INVITE_ONLY}, {@code WAITLIST}, allowlist/blocklist,
 *       disposable email, and {@code +tag} rules).</li>
 *   <li>Short 6-digit OTP codes are stored as HMAC-SHA-256 using a domain-separated server subkey derived
 *       from {@link KeyEncryptionService}, per-challenge 128-bit salt, and bound to {@code realmId}, {@code userId},
 *       and {@code purpose}.</li>
 *   <li>High-entropy (256-bit) magic link tokens are stored as SHA-256 hex digests only.</li>
 *   <li>Consumption is atomic via PostgreSQL {@code UPDATE ... RETURNING}.</li>
 *   <li>All request endpoints emit neutral responses regardless of account existence to prevent user enumeration.</li>
 *   <li>Email I/O runs strictly outside database transactions so slow SMTP never holds a HikariCP connection.</li>
 * </ul>
 */
@ImportRuntimeHints(PasswordlessRuntimeHints.class)
@Service
public class PasswordlessAuthService {

	private static final Logger log = LoggerFactory.getLogger(PasswordlessAuthService.class);

	public static final int OTP_LENGTH = 6;
	public static final int OTP_LIFETIME_MINUTES = 10;
	public static final int VERIFICATION_CODE_LIFETIME_MINUTES = 15;
	public static final int DEFAULT_MAGIC_LINK_LIFETIME_SECONDS = 900;
	public static final int MAX_ATTEMPTS = 5;
	public static final long RESEND_COOLDOWN_SECONDS = 60;

	private static final String SUBKEY_PURPOSE = "warden.passwordless.otp.hmac.v1";
	private static final int SALT_BYTES = 16;
	private static final int MAGIC_TOKEN_BYTES = 32;
	private static final HexFormat HEX = HexFormat.of();
	private static final UUID DUMMY_UUID = new UUID(0L, 0L);

	private final PasswordlessChallengeRepository challengeRepository;
	private final UserService userService;
	private final RealmSmtpService realmSmtpService;
	private final EmailTemplateService emailTemplateService;
	private final AuditLogService auditLogService;
	private final @Nullable AttackProtectionPolicyService attackProtectionPolicyService;
	private final WardenPublicUrl publicUrl;
	private final List<byte[]> otpVerificationHmacKeys;
	private final SecureRandom secureRandom;
	private final Clock clock;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;

	/**
	 * Tracks request cooldowns per {@code realmId + purpose + normalizedEmail} even for non-existent
	 * accounts so response timing/cooldown UX never reveals whether an email exists.
	 */
	private final Cache<String, Instant> requestCooldownCache = Caffeine.newBuilder()
			.maximumSize(50_000)
			.expireAfterWrite(Duration.ofSeconds(RESEND_COOLDOWN_SECONDS))
			.build();

	@Autowired
	public PasswordlessAuthService(
			PasswordlessChallengeRepository challengeRepository,
			UserService userService,
			RealmSmtpService realmSmtpService,
			EmailTemplateService emailTemplateService,
			AuditLogService auditLogService,
			@Nullable AttackProtectionPolicyService attackProtectionPolicyService,
			KeyEncryptionService keyEncryptionService,
			WardenPublicUrl publicUrl,
			PlatformTransactionManager transactionManager
	) {
		this(
				challengeRepository,
				userService,
				realmSmtpService,
				emailTemplateService,
				auditLogService,
				attackProtectionPolicyService,
				keyEncryptionService.deriveVerificationSubkeys(SUBKEY_PURPOSE),
				publicUrl,
				new SecureRandom(),
				Clock.systemUTC(),
				transactionManager
		);
	}

	PasswordlessAuthService(
			PasswordlessChallengeRepository challengeRepository,
			UserService userService,
			RealmSmtpService realmSmtpService,
			EmailTemplateService emailTemplateService,
			AuditLogService auditLogService,
			@Nullable AttackProtectionPolicyService attackProtectionPolicyService,
			byte[] otpHmacKey,
			WardenPublicUrl publicUrl,
			SecureRandom secureRandom,
			Clock clock,
			PlatformTransactionManager transactionManager
	) {
		this(
				challengeRepository,
				userService,
				realmSmtpService,
				emailTemplateService,
				auditLogService,
				attackProtectionPolicyService,
				otpHmacKey != null ? List.of(otpHmacKey) : List.of(),
				publicUrl,
				secureRandom,
				clock,
				transactionManager
		);
	}

	PasswordlessAuthService(
			PasswordlessChallengeRepository challengeRepository,
			UserService userService,
			RealmSmtpService realmSmtpService,
			EmailTemplateService emailTemplateService,
			AuditLogService auditLogService,
			@Nullable AttackProtectionPolicyService attackProtectionPolicyService,
			List<byte[]> otpVerificationHmacKeys,
			WardenPublicUrl publicUrl,
			SecureRandom secureRandom,
			Clock clock,
			PlatformTransactionManager transactionManager
	) {
		if (otpVerificationHmacKeys == null || otpVerificationHmacKeys.isEmpty()) {
			throw new IllegalArgumentException("At least one OTP HMAC key is required");
		}
		List<byte[]> clonedKeys = new ArrayList<>(otpVerificationHmacKeys.size());
		for (byte[] key : otpVerificationHmacKeys) {
			if (key == null || key.length < 16) {
				throw new IllegalArgumentException("OTP HMAC key must be at least 16 bytes");
			}
			clonedKeys.add(key.clone());
		}
		this.challengeRepository = challengeRepository;
		this.userService = userService;
		this.realmSmtpService = realmSmtpService;
		this.emailTemplateService = emailTemplateService;
		this.auditLogService = auditLogService;
		this.attackProtectionPolicyService = attackProtectionPolicyService;
		this.otpVerificationHmacKeys = List.copyOf(clonedKeys);
		this.publicUrl = publicUrl;
		this.secureRandom = secureRandom != null ? secureRandom : new SecureRandom();
		this.clock = clock != null ? clock : Clock.systemUTC();
		if (transactionManager != null) {
			TransactionTemplate read = new TransactionTemplate(transactionManager);
			read.setReadOnly(true);
			this.readTx = read;
			this.writeTx = new TransactionTemplate(transactionManager);
		}
		else {
			this.readTx = TransactionOperations.withoutTransaction();
			this.writeTx = TransactionOperations.withoutTransaction();
		}
	}

	/**
	 * Requests a passwordless Email OTP login challenge for an existing enabled, unlocked user.
	 * Never creates accounts and never throws/leaks whether the email exists.
	 */
	@Transactional(propagation = Propagation.NOT_SUPPORTED)
	public void requestEmailOtpLogin(Realm realm, String rawEmail, String ip, String userAgent) {
		if (realm == null || !realm.passwordlessEmailOtpEnabled()) {
			throw new IllegalStateException("Passwordless email OTP login is not enabled for this realm");
		}
		String normalizedEmail = EmailIdentifierNormalizer.normalizeEmailLenient(rawEmail);
		if (normalizedEmail == null) {
			performDummyOtpHash();
			return;
		}
		Instant now = now();
		String cacheKey = cooldownKey(realm.id(), PasswordlessChallengePurpose.LOGIN_EMAIL_OTP, normalizedEmail);
		if (isCoolingDown(cacheKey, now)) {
			return;
		}
		this.requestCooldownCache.put(cacheKey, now);

		Optional<User> eligibleUser = findEligibleLoginUser(realm, normalizedEmail, now);
		if (eligibleUser.isEmpty()) {
			performDummyOtpHash();
			return;
		}
		User user = eligibleUser.get();

		boolean smtpEnabled = Boolean.TRUE.equals(this.readTx.execute(status -> {
			if (!this.realmSmtpService.getOrDefaults(realm.id()).enabled()) {
				return false;
			}
			Optional<PasswordlessChallenge> latest = this.challengeRepository.findLatest(
					realm.id(), user.id(), PasswordlessChallengePurpose.LOGIN_EMAIL_OTP);
			if (latest.isPresent() && computeCooldownRemainingSeconds(latest.get().lastSentAt(), now) > 0) {
				return false;
			}
			return true;
		}));
		if (!smtpEnabled) {
			return;
		}

		String code = generateNumericCode(OTP_LENGTH);
		String salt = generateSaltHex();
		String secretHash = hashOtpCode(salt, realm.id(), user.id(), PasswordlessChallengePurpose.LOGIN_EMAIL_OTP, code);
		Instant expiresAt = now.plusSeconds(OTP_LIFETIME_MINUTES * 60L);

		// Persist before sending or send before persisting? Send outside DB tx, persist only if delivered so
		// SMTP failures do not silently invalidate an existing working code.
		try {
			this.emailTemplateService.sendTransactionalEmailOrThrow(
					realm,
					EmailTemplateKey.PASSWORDLESS_EMAIL_OTP,
					EmailRecipient.fromUser(user),
					null,
					Map.of(
							"code", code,
							"code_lifetime_minutes", Integer.toString(OTP_LIFETIME_MINUTES)
					)
			);
		}
		catch (EmailDeliveryException ex) {
			log.warn("Failed to deliver passwordless OTP email in realm {}", realm.id());
			return;
		}

		this.writeTx.executeWithoutResult(status -> {
			this.challengeRepository.invalidateOpenChallenges(
					realm.id(), user.id(), PasswordlessChallengePurpose.LOGIN_EMAIL_OTP, now);
			this.challengeRepository.insert(new PasswordlessChallenge(
					null,
					realm.id(),
					user.id(),
					PasswordlessChallengePurpose.LOGIN_EMAIL_OTP,
					secretHash,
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
					AuditAction.PASSWORDLESS_CHALLENGE_SENT,
					"USER",
					user.id().toString(),
					ip,
					userAgent,
					"method=email_otp"
			);
		});
	}

	/**
	 * Requests a passwordless Magic Link login challenge for an existing enabled, unlocked user.
	 * Never creates accounts and never throws/leaks whether the email exists.
	 */
	@Transactional(propagation = Propagation.NOT_SUPPORTED)
	public void requestMagicLinkLogin(Realm realm, String rawEmail, String baseUrl, String ip, String userAgent) {
		if (realm == null || !realm.passwordlessMagicLinkEnabled()) {
			throw new IllegalStateException("Passwordless magic link login is not enabled for this realm");
		}
		String normalizedEmail = EmailIdentifierNormalizer.normalizeEmailLenient(rawEmail);
		if (normalizedEmail == null) {
			performDummySha256();
			return;
		}
		Instant now = now();
		String cacheKey = cooldownKey(realm.id(), PasswordlessChallengePurpose.LOGIN_MAGIC_LINK, normalizedEmail);
		if (isCoolingDown(cacheKey, now)) {
			return;
		}
		this.requestCooldownCache.put(cacheKey, now);

		Optional<User> eligibleUser = findEligibleLoginUser(realm, normalizedEmail, now);
		if (eligibleUser.isEmpty()) {
			performDummySha256();
			return;
		}
		User user = eligibleUser.get();

		int lifetimeSeconds = Boolean.TRUE.equals(this.readTx.execute(status -> {
			if (!this.realmSmtpService.getOrDefaults(realm.id()).enabled()) {
				return false;
			}
			Optional<PasswordlessChallenge> latest = this.challengeRepository.findLatest(
					realm.id(), user.id(), PasswordlessChallengePurpose.LOGIN_MAGIC_LINK);
			if (latest.isPresent() && computeCooldownRemainingSeconds(latest.get().lastSentAt(), now) > 0) {
				return false;
			}
			return true;
		})) ? resolveMagicLinkLifetimeSeconds(realm.id()) : 0;
		if (lifetimeSeconds <= 0) {
			return;
		}

		String rawToken = generateRawToken();
		String secretHash = sha256Hex(rawToken);
		Instant expiresAt = now.plusSeconds(lifetimeSeconds);
		String effectiveBaseUrl = (baseUrl != null && !baseUrl.isBlank()) ? baseUrl : this.publicUrl.baseUrl();
		String magicUrl = UriComponentsBuilder.fromUriString(effectiveBaseUrl)
				.path("/realms/{realm}/login/magic")
				.queryParam("token", rawToken)
				.buildAndExpand(realm.name())
				.toUriString();

		try {
			this.emailTemplateService.sendTransactionalEmailOrThrow(
					realm,
					EmailTemplateKey.PASSWORDLESS_MAGIC_LINK,
					EmailRecipient.fromUser(user),
					null,
					Map.of(
							"url", magicUrl,
							"url_lifetime_minutes", Integer.toString(Math.max(1, Math.round(lifetimeSeconds / 60.0f)))
					)
			);
		}
		catch (EmailDeliveryException ex) {
			log.warn("Failed to deliver magic link email in realm {}", realm.id());
			return;
		}

		this.writeTx.executeWithoutResult(status -> {
			this.challengeRepository.invalidateOpenChallenges(
					realm.id(), user.id(), PasswordlessChallengePurpose.LOGIN_MAGIC_LINK, now);
			this.challengeRepository.insert(new PasswordlessChallenge(
					null,
					realm.id(),
					user.id(),
					PasswordlessChallengePurpose.LOGIN_MAGIC_LINK,
					secretHash,
					null,
					0,
					1,
					expiresAt,
					null,
					now,
					now
			));
			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.PASSWORDLESS_CHALLENGE_SENT,
					"USER",
					user.id().toString(),
					ip,
					userAgent,
					"method=magic_link"
			);
		});
	}

	/**
	 * Verifies and atomically consumes a passwordless Email OTP challenge.
	 * Proving ownership of the user's email address also marks {@code emailVerified = true} if pending.
	 */
	@Transactional
	public Optional<User> verifyEmailOtpLogin(
			Realm realm,
			String rawEmail,
			String submittedCode,
			String ip,
			String userAgent
	) {
		if (realm == null || !realm.passwordlessEmailOtpEnabled()) {
			return Optional.empty();
		}
		String normalizedEmail = EmailIdentifierNormalizer.normalizeEmailLenient(rawEmail);
		if (normalizedEmail == null || submittedCode == null || submittedCode.isBlank()) {
			performDummyOtpHash();
			return Optional.empty();
		}
		Instant now = now();
		Optional<User> userOpt = findEligibleLoginUser(realm, normalizedEmail, now);
		if (userOpt.isEmpty()) {
			performDummyOtpHash();
			return Optional.empty();
		}
		User user = userOpt.get();
		Optional<User> verified = verifyAndConsumeOtp(
				realm,
				user,
				PasswordlessChallengePurpose.LOGIN_EMAIL_OTP,
				submittedCode,
				AuditAction.PASSWORDLESS_LOGIN_FAILED,
				ip,
				userAgent
		);
		if (verified.isEmpty()) {
			return Optional.empty();
		}
		User result = ensureEmailVerifiedOnPasswordlessSuccess(realm, verified.get(), ip, userAgent);
		return Optional.of(result);
	}

	/**
	 * Read-only inspection of a magic link token so email scanners/prefetchers calling {@code GET}
	 * never consume the single-use challenge.
	 */
	@Transactional(readOnly = true)
	public boolean isMagicLinkTokenValid(Realm realm, String rawToken) {
		if (realm == null || !realm.passwordlessMagicLinkEnabled() || rawToken == null || rawToken.isBlank()) {
			return false;
		}
		String secretHash = sha256Hex(rawToken.trim());
		Instant now = now();
		Optional<PasswordlessChallenge> challengeOpt =
				this.challengeRepository.findByRealmAndMagicLinkHash(realm.id(), secretHash);
		if (challengeOpt.isEmpty()) {
			return false;
		}
		PasswordlessChallenge challenge = challengeOpt.get();
		if (!challenge.isUsable(now)) {
			return false;
		}
		return this.userService.findById(realm.id(), challenge.userId())
				.map(user -> isUserEligibleForLogin(realm, user, now))
				.orElse(false);
	}

	/**
	 * Atomically consumes a magic link token on {@code POST} and returns the authenticated user if valid.
	 * Proving ownership of the user's email address also marks {@code emailVerified = true} if pending.
	 */
	@Transactional
	public Optional<User> consumeMagicLinkLogin(Realm realm, String rawToken, String ip, String userAgent) {
		if (realm == null || !realm.passwordlessMagicLinkEnabled() || rawToken == null || rawToken.isBlank()) {
			return Optional.empty();
		}
		Instant now = now();
		String secretHash = sha256Hex(rawToken.trim());
		Optional<PasswordlessChallenge> consumedOpt =
				this.challengeRepository.consumeMagicLinkReturning(realm.id(), secretHash, now);
		if (consumedOpt.isEmpty()) {
			return Optional.empty();
		}
		PasswordlessChallenge consumed = consumedOpt.get();
		Optional<User> userOpt = this.userService.findById(realm.id(), consumed.userId());
		if (userOpt.isEmpty() || !isUserEligibleForLogin(realm, userOpt.get(), now)) {
			return Optional.empty();
		}
		User user = ensureEmailVerifiedOnPasswordlessSuccess(realm, userOpt.get(), ip, userAgent);
		return Optional.of(user);
	}

	/**
	 * Issues a 6-digit email verification code for a newly registered or unverified user (DB write only).
	 * Returns the raw code so the caller can deliver it outside the enclosing transaction.
	 */
	@Transactional
	public String issueVerificationCode(Realm realm, User user) {
		if (realm == null || user == null || realm.id() == null || !realm.id().equals(user.realmId())) {
			throw new IllegalArgumentException("Valid realm and user are required");
		}
		Instant now = now();
		this.challengeRepository.invalidateOpenChallenges(
				realm.id(), user.id(), PasswordlessChallengePurpose.EMAIL_VERIFICATION_CODE, now);
		String code = generateNumericCode(OTP_LENGTH);
		String salt = generateSaltHex();
		String secretHash = hashOtpCode(
				salt, realm.id(), user.id(), PasswordlessChallengePurpose.EMAIL_VERIFICATION_CODE, code);
		Instant expiresAt = now.plusSeconds(VERIFICATION_CODE_LIFETIME_MINUTES * 60L);
		this.challengeRepository.insert(new PasswordlessChallenge(
				null,
				realm.id(),
				user.id(),
				PasswordlessChallengePurpose.EMAIL_VERIFICATION_CODE,
				secretHash,
				salt,
				0,
				MAX_ATTEMPTS,
				expiresAt,
				null,
				now,
				now
		));
		return code;
	}

	/**
	 * Sends a previously issued 6-digit verification code email outside any DB transaction.
	 */
	@Transactional(propagation = Propagation.NOT_SUPPORTED)
	public boolean sendVerificationCodeEmail(Realm realm, User user, String rawCode, String ip, String userAgent) {
		if (realm == null || user == null || rawCode == null || rawCode.isBlank()) {
			return false;
		}
		if (!this.realmSmtpService.getOrDefaults(realm.id()).enabled()) {
			return false;
		}
		try {
			this.emailTemplateService.sendTransactionalEmailOrThrow(
					realm,
					EmailTemplateKey.EMAIL_VERIFICATION_CODE,
					EmailRecipient.fromUser(user),
					null,
					Map.of(
							"code", rawCode,
							"code_lifetime_minutes", Integer.toString(VERIFICATION_CODE_LIFETIME_MINUTES)
					)
			);
			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.VERIFICATION_CODE_SENT,
					"USER",
					user.id().toString(),
					ip,
					userAgent,
					user.email()
			);
			return true;
		}
		catch (EmailDeliveryException ex) {
			log.warn("Failed to deliver verification code email for user {} in realm {}", user.id(), realm.id());
			return false;
		}
	}

	/**
	 * Resends a 6-digit verification code with cooldown enforcement.
	 */
	@Transactional(propagation = Propagation.NOT_SUPPORTED)
	public boolean resendVerificationCode(Realm realm, User user, String ip, String userAgent) {
		if (realm == null || !realm.emailVerificationCodeEnabled() || user == null || user.emailVerified() || !user.enabled()) {
			return false;
		}
		Instant now = now();
		boolean allowed = Boolean.TRUE.equals(this.readTx.execute(status -> {
			if (!this.realmSmtpService.getOrDefaults(realm.id()).enabled()) {
				return false;
			}
			Optional<PasswordlessChallenge> latest = this.challengeRepository.findLatest(
					realm.id(), user.id(), PasswordlessChallengePurpose.EMAIL_VERIFICATION_CODE);
			return latest.isEmpty() || computeCooldownRemainingSeconds(latest.get().lastSentAt(), now) <= 0;
		}));
		if (!allowed) {
			return false;
		}
		String rawCode = this.writeTx.execute(status -> issueVerificationCode(realm, user));
		return sendVerificationCodeEmail(realm, user, rawCode, ip, userAgent);
	}

	/**
	 * Atomically verifies and consumes a 6-digit sign-up email verification code.
	 */
	@Transactional
	public Optional<User> verifyEmailCode(Realm realm, String rawEmail, String submittedCode, String ip, String userAgent) {
		if (realm == null || !realm.emailVerificationCodeEnabled()) {
			return Optional.empty();
		}
		String normalizedEmail = EmailIdentifierNormalizer.normalizeEmailLenient(rawEmail);
		if (normalizedEmail == null || submittedCode == null || submittedCode.isBlank()) {
			performDummyOtpHash();
			return Optional.empty();
		}
		Optional<User> userOpt = this.userService.findByEmail(realm.id(), normalizedEmail);
		if (userOpt.isEmpty() || !userOpt.get().enabled()) {
			performDummyOtpHash();
			return Optional.empty();
		}
		User user = userOpt.get();
		Optional<User> verified = verifyAndConsumeOtp(
				realm,
				user,
				PasswordlessChallengePurpose.EMAIL_VERIFICATION_CODE,
				submittedCode,
				AuditAction.VERIFICATION_CODE_FAILED,
				ip,
				userAgent
		);
		if (verified.isEmpty()) {
			return Optional.empty();
		}
		User existing = verified.get();
		boolean wasVerified = existing.emailVerified();
		User updated = this.userService.setEmailVerified(realm.id(), existing.id(), true);
		this.auditLogService.record(
				realm.id(),
				updated.id(),
				updated.username(),
				AuditAction.EMAIL_VERIFIED,
				"USER",
				updated.id().toString(),
				ip,
				userAgent,
				"method=code"
		);
		if (!wasVerified) {
			this.emailTemplateService.sendSecurityNotificationAsync(
					realm.id(),
					EmailTemplateKey.WELCOME_EMAIL,
					EmailRecipient.fromUser(updated),
					null,
					Map.of()
			);
		}
		return Optional.of(updated);
	}

	public long cooldownRemainingSeconds(UUID realmId, PasswordlessChallengePurpose purpose, String rawEmail) {
		String normalized = EmailIdentifierNormalizer.normalizeEmailLenient(rawEmail);
		if (realmId == null || purpose == null || normalized == null) {
			return 0;
		}
		Instant last = this.requestCooldownCache.getIfPresent(cooldownKey(realmId, purpose, normalized));
		if (last == null) {
			return 0;
		}
		return computeCooldownRemainingSeconds(last, now());
	}

	public static String maskEmail(String email) {
		return EmailMfaService.maskEmail(email);
	}

	String hashOtpCode(
			String salt,
			UUID realmId,
			UUID userId,
			PasswordlessChallengePurpose purpose,
			String code
	) {
		return hashOtpCode(this.otpVerificationHmacKeys.getFirst(), salt, realmId, userId, purpose, code);
	}

	private static String hashOtpCode(
			byte[] hmacKey,
			String salt,
			UUID realmId,
			UUID userId,
			PasswordlessChallengePurpose purpose,
			String code
	) {
		String payload = salt + ":" + realmId + ":" + userId + ":" + purpose.name() + ":" + code;
		return hmacSha256Hex(hmacKey, payload);
	}

	static String sha256Hex(String input) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			return HEX.formatHex(digest.digest(input.getBytes(StandardCharsets.UTF_8)));
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-256 algorithm not available", ex);
		}
	}

	private Optional<User> verifyAndConsumeOtp(
			Realm realm,
			User user,
			PasswordlessChallengePurpose purpose,
			String submittedCode,
			AuditAction failureAction,
			String ip,
			String userAgent
	) {
		Instant now = now();
		Optional<PasswordlessChallenge> challengeOpt =
				this.challengeRepository.findLatestActive(realm.id(), user.id(), purpose);
		if (challengeOpt.isEmpty()) {
			performDummyOtpHash();
			recordFailureAudit(realm, user, failureAction, ip, userAgent, "purpose=" + purpose.name() + ",reason=no_active_challenge");
			return Optional.empty();
		}
		PasswordlessChallenge challenge = challengeOpt.get();
		if (challenge.isExpired(now) || challenge.isExhausted()) {
			this.challengeRepository.invalidateOpenChallenges(realm.id(), user.id(), purpose, now);
			recordFailureAudit(realm, user, failureAction, ip, userAgent, "purpose=" + purpose.name() + ",reason=expired_or_exhausted");
			return Optional.empty();
		}

		String trimmed = submittedCode.trim();
		byte[] storedHashBytes = challenge.secretHash().getBytes(StandardCharsets.UTF_8);
		boolean matches = false;
		for (byte[] key : this.otpVerificationHmacKeys) {
			String computedHash = hashOtpCode(key, challenge.salt(), realm.id(), user.id(), purpose, trimmed);
			if (MessageDigest.isEqual(computedHash.getBytes(StandardCharsets.UTF_8), storedHashBytes)) {
				matches = true;
			}
		}
		if (!matches) {
			this.challengeRepository.incrementAttemptsAndInvalidateIfExhausted(realm.id(), challenge.id(), now);
			recordFailureAudit(realm, user, failureAction, ip, userAgent, "purpose=" + purpose.name() + ",reason=invalid_code");
			return Optional.empty();
		}

		Optional<PasswordlessChallenge> consumed =
				this.challengeRepository.consumeIfValidReturning(realm.id(), challenge.id(), now);
		if (consumed.isEmpty()) {
			recordFailureAudit(realm, user, failureAction, ip, userAgent, "purpose=" + purpose.name() + ",reason=already_consumed");
			return Optional.empty();
		}
		return Optional.of(user);
	}

	private Optional<User> findEligibleLoginUser(Realm realm, String normalizedEmail, Instant now) {
		return this.userService.findByEmail(realm.id(), normalizedEmail)
				.filter(user -> isUserEligibleForLogin(realm, user, now));
	}

	private boolean isUserEligibleForLogin(Realm realm, User user, Instant now) {
		if (!user.enabled()) {
			return false;
		}
		if (realm.emailVerificationRequired() && !user.emailVerified()) {
			return false;
		}
		boolean locked = this.attackProtectionPolicyService != null
				? this.attackProtectionPolicyService.isAccountLocked(realm.id(), user)
				: (realm.bruteForceEnabled() && user.isLocked(now));
		return !locked;
	}

	private User ensureEmailVerifiedOnPasswordlessSuccess(Realm realm, User user, String ip, String userAgent) {
		if (user.emailVerified()) {
			return user;
		}
		User verified = this.userService.setEmailVerified(realm.id(), user.id(), true);
		this.auditLogService.record(
				realm.id(),
				verified.id(),
				verified.username(),
				AuditAction.EMAIL_VERIFIED,
				"USER",
				verified.id().toString(),
				ip,
				userAgent,
				"method=passwordless"
		);
		return verified;
	}

	private int resolveMagicLinkLifetimeSeconds(UUID realmId) {
		RealmEmailTemplate template = this.emailTemplateService.getOrDefault(
				realmId, EmailTemplateKey.PASSWORDLESS_MAGIC_LINK);
		return template.effectiveUrlLifetimeSeconds() > 0
				? template.effectiveUrlLifetimeSeconds()
				: DEFAULT_MAGIC_LINK_LIFETIME_SECONDS;
	}

	private boolean isCoolingDown(String cacheKey, Instant now) {
		Instant last = this.requestCooldownCache.getIfPresent(cacheKey);
		return last != null && computeCooldownRemainingSeconds(last, now) > 0;
	}

	private void recordFailureAudit(
			Realm realm,
			User user,
			AuditAction action,
			String ip,
			String userAgent,
			String details
	) {
		this.auditLogService.record(
				realm.id(),
				user.id(),
				user.username(),
				action,
				"USER",
				user.id().toString(),
				ip,
				userAgent,
				details
		);
	}

	private void performDummyOtpHash() {
		for (byte[] key : this.otpVerificationHmacKeys) {
			hashOtpCode(key, "00000000000000000000000000000000", DUMMY_UUID, DUMMY_UUID,
					PasswordlessChallengePurpose.LOGIN_EMAIL_OTP, "000000");
		}
	}

	private void performDummySha256() {
		sha256Hex("dummy-token-timing-guard");
	}

	private static String hmacSha256Hex(byte[] hmacKey, String input) {
		try {
			Mac mac = Mac.getInstance("HmacSHA256");
			mac.init(new SecretKeySpec(hmacKey, "HmacSHA256"));
			return HEX.formatHex(mac.doFinal(input.getBytes(StandardCharsets.UTF_8)));
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("HMAC-SHA-256 computation failed", ex);
		}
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
		return HEX.formatHex(bytes);
	}

	private String generateRawToken() {
		byte[] bytes = new byte[MAGIC_TOKEN_BYTES];
		this.secureRandom.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	private static String cooldownKey(UUID realmId, PasswordlessChallengePurpose purpose, String normalizedEmail) {
		return realmId + "|" + purpose.name() + "|" + normalizedEmail;
	}

	private static long computeCooldownRemainingSeconds(Instant lastSentAt, Instant now) {
		Instant cooldownUntil = lastSentAt.plusSeconds(RESEND_COOLDOWN_SECONDS);
		long remainingMillis = Duration.between(now, cooldownUntil).toMillis();
		if (remainingMillis <= 0) {
			return 0;
		}
		return (remainingMillis + 999) / 1000;
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

}
