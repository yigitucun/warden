package com.yigitucun.warden.mfa.application;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.jwk.application.EncryptionContext;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.mfa.domain.UserTotpCredential;
import com.yigitucun.warden.mfa.infrastructure.UserRecoveryCodeRepository;
import com.yigitucun.warden.mfa.infrastructure.UserTotpCredentialRepository;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import com.yigitucun.warden.mfa.infrastructure.MfaRuntimeHints;
import org.springframework.context.annotation.ImportRuntimeHints;

@ImportRuntimeHints(MfaRuntimeHints.class)
@Service
@Transactional(readOnly = true)
public class TotpMfaService {

	public static final int RECOVERY_CODE_COUNT = 10;

	private static final String RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
	private static final int RECOVERY_CODE_CHARS = 8;

	private final UserTotpCredentialRepository totpRepository;
	private final UserRecoveryCodeRepository recoveryCodeRepository;
	private final TotpService totpService;
	private final KeyEncryptionService keyEncryptionService;
	private final UserService userService;
	private final SecureRandom secureRandom;
	private final Clock clock;

	@Autowired
	public TotpMfaService(
			UserTotpCredentialRepository totpRepository,
			UserRecoveryCodeRepository recoveryCodeRepository,
			TotpService totpService,
			KeyEncryptionService keyEncryptionService,
			UserService userService
	) {
		this(
				totpRepository,
				recoveryCodeRepository,
				totpService,
				keyEncryptionService,
				userService,
				new SecureRandom(),
				Clock.systemUTC()
		);
	}

	TotpMfaService(
			UserTotpCredentialRepository totpRepository,
			UserRecoveryCodeRepository recoveryCodeRepository,
			TotpService totpService,
			KeyEncryptionService keyEncryptionService,
			UserService userService,
			SecureRandom secureRandom,
			Clock clock
	) {
		this.totpRepository = totpRepository;
		this.recoveryCodeRepository = recoveryCodeRepository;
		this.totpService = totpService;
		this.keyEncryptionService = keyEncryptionService;
		this.userService = userService;
		this.secureRandom = secureRandom;
		this.clock = clock;
	}

	public boolean isMfaEnabled(UUID realmId, UUID userId) {
		requireIds(realmId, userId);
		return this.totpRepository.findByRealmIdAndUserId(realmId, userId)
				.map(UserTotpCredential::enabled)
				.orElse(false);
	}

	public long countUnusedRecoveryCodes(UUID realmId, UUID userId) {
		requireIds(realmId, userId);
		return this.recoveryCodeRepository.countUnusedByRealmIdAndUserId(realmId, userId);
	}

	@Transactional
	public TotpSetupData beginEnrollment(Realm realm, User user) {
		if (realm == null || user == null || !realm.id().equals(user.realmId())) {
			throw new IllegalArgumentException("Valid realm and user are required");
		}
		this.userService.getById(realm.id(), user.id());

		Optional<UserTotpCredential> existing = this.totpRepository.findByRealmIdAndUserId(realm.id(), user.id());
		if (existing.isPresent() && existing.get().enabled()) {
			throw new IllegalStateException("Two-factor authentication is already enabled");
		}

		String base32Secret = this.totpService.generateBase32Secret();
		String encryptedSecret = this.keyEncryptionService.encrypt(
				base32Secret,
				EncryptionContext.totpSecret(realm.id(), user.id())
		);
		this.totpRepository.upsertPending(realm.id(), user.id(), encryptedSecret, now());

		return buildSetupData(realm, user, base32Secret);
	}

	public Optional<TotpSetupData> findPendingEnrollment(Realm realm, User user) {
		if (realm == null || user == null || !realm.id().equals(user.realmId())) {
			return Optional.empty();
		}
		return this.totpRepository.findByRealmIdAndUserId(realm.id(), user.id())
				.filter(cred -> !cred.enabled())
				.map(cred -> {
					String base32Secret = this.keyEncryptionService.decrypt(
							cred.encryptedSecret(),
							EncryptionContext.totpSecret(cred.realmId(), cred.userId())
					);
					return buildSetupData(realm, user, base32Secret);
				});
	}

	@Transactional
	public void cancelPendingEnrollment(UUID realmId, UUID userId) {
		requireIds(realmId, userId);
		this.totpRepository.deletePendingByRealmIdAndUserId(realmId, userId);
	}

	@Transactional
	public List<String> confirmEnrollment(UUID realmId, UUID userId, String verificationCode) {
		requireIds(realmId, userId);
		this.userService.getById(realmId, userId);

		UserTotpCredential credential = this.totpRepository.findByRealmIdAndUserId(realmId, userId)
				.orElseThrow(() -> new InvalidMfaCodeException("No pending MFA setup found"));
		if (credential.enabled()) {
			throw new IllegalStateException("Two-factor authentication is already enabled");
		}

		Instant now = now();
		String base32Secret = this.keyEncryptionService.decrypt(
				credential.encryptedSecret(),
				EncryptionContext.totpSecret(realmId, userId)
		);
		OptionalLong matchedStep = this.totpService.verifyCode(base32Secret, verificationCode, now, null);
		if (matchedStep.isEmpty()) {
			throw new InvalidMfaCodeException("Invalid verification code");
		}

		this.totpRepository.activate(realmId, userId, matchedStep.getAsLong(), now);

		List<String> rawRecoveryCodes = generateUniqueRecoveryCodes();
		List<String> hashes = rawRecoveryCodes.stream()
				.map(TotpMfaService::hashRecoveryCode)
				.toList();
		this.recoveryCodeRepository.replaceCodesForUser(realmId, userId, hashes, now);
		return rawRecoveryCodes;
	}

	@Transactional
	public MfaChallengeOutcome verifyChallenge(UUID realmId, UUID userId, String submittedCode) {
		return verifyChallenge(realmId, userId, submittedCode, true);
	}

	@Transactional
	public MfaChallengeOutcome verifyChallenge(
			UUID realmId,
			UUID userId,
			String submittedCode,
			boolean allowRecoveryCodes
	) {
		requireIds(realmId, userId);
		if (submittedCode == null || submittedCode.isBlank()) {
			return MfaChallengeOutcome.FAILURE;
		}

		Optional<UserTotpCredential> credentialOpt = this.totpRepository.findByRealmIdAndUserId(realmId, userId);
		if (credentialOpt.isEmpty() || !credentialOpt.get().enabled()) {
			return MfaChallengeOutcome.FAILURE;
		}
		UserTotpCredential credential = credentialOpt.get();
		Instant now = now();

		String base32Secret = this.keyEncryptionService.decrypt(
				credential.encryptedSecret(),
				EncryptionContext.totpSecret(realmId, userId)
		);
		OptionalLong matchedStep = this.totpService.verifyCode(
				base32Secret,
				submittedCode,
				now,
				credential.lastUsedTimeStep()
		);
		if (matchedStep.isPresent()
				&& this.totpRepository.advanceLastUsedTimeStep(realmId, userId, matchedStep.getAsLong())) {
			return MfaChallengeOutcome.TOTP_SUCCESS;
		}

		if (allowRecoveryCodes) {
			String normalizedRecovery = normalizeRecoveryCode(submittedCode);
			if (normalizedRecovery != null) {
				String hash = sha256Hex(normalizedRecovery);
				if (this.recoveryCodeRepository.consumeCode(realmId, userId, hash, now)) {
					return MfaChallengeOutcome.RECOVERY_CODE_SUCCESS;
				}
			}
		}

		return MfaChallengeOutcome.FAILURE;
	}

	@Transactional
	public List<String> regenerateRecoveryCodes(UUID realmId, UUID userId) {
		requireIds(realmId, userId);
		this.userService.getById(realmId, userId);

		UserTotpCredential credential = this.totpRepository.findByRealmIdAndUserId(realmId, userId)
				.filter(UserTotpCredential::enabled)
				.orElseThrow(() -> new IllegalStateException("TOTP MFA is not enabled"));

		List<String> rawRecoveryCodes = generateUniqueRecoveryCodes();
		List<String> hashes = rawRecoveryCodes.stream()
				.map(TotpMfaService::hashRecoveryCode)
				.toList();
		this.recoveryCodeRepository.replaceCodesForUser(realmId, credential.userId(), hashes, now());
		return rawRecoveryCodes;
	}

	@Transactional
	public void disableMfa(UUID realmId, UUID userId) {
		requireIds(realmId, userId);
		this.userService.getById(realmId, userId);
		this.recoveryCodeRepository.deleteAllByRealmIdAndUserId(realmId, userId);
		this.totpRepository.deleteByRealmIdAndUserId(realmId, userId);
	}

	static String hashRecoveryCode(String rawCode) {
		String normalized = normalizeRecoveryCode(rawCode);
		if (normalized == null) {
			throw new IllegalArgumentException("Invalid recovery code format");
		}
		return sha256Hex(normalized);
	}

	static String normalizeRecoveryCode(String raw) {
		if (raw == null) {
			return null;
		}
		String stripped = raw.trim().replace("-", "").replace(" ", "").toUpperCase(Locale.ROOT);
		if (stripped.length() != RECOVERY_CODE_CHARS) {
			return null;
		}
		for (int i = 0; i < stripped.length(); i++) {
			char c = stripped.charAt(i);
			if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) {
				return null;
			}
		}
		return stripped;
	}

	private TotpSetupData buildSetupData(Realm realm, User user, String base32Secret) {
		String issuer = "Warden (" + realm.name() + ")";
		String otpAuthUri = this.totpService.buildOtpAuthUri(issuer, user.username(), base32Secret);
		String qrDataUri = this.totpService.generateQrCodeDataUri(otpAuthUri);
		return new TotpSetupData(base32Secret, otpAuthUri, qrDataUri);
	}

	private List<String> generateUniqueRecoveryCodes() {
		Set<String> codes = new LinkedHashSet<>(RECOVERY_CODE_COUNT);
		while (codes.size() < RECOVERY_CODE_COUNT) {
			StringBuilder sb = new StringBuilder(9);
			for (int i = 0; i < RECOVERY_CODE_CHARS; i++) {
				if (i == 4) {
					sb.append('-');
				}
				int idx = this.secureRandom.nextInt(RECOVERY_ALPHABET.length());
				sb.append(RECOVERY_ALPHABET.charAt(idx));
			}
			codes.add(sb.toString());
		}
		return new ArrayList<>(codes);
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
