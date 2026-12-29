package com.yigitucun.warden.passkey.domain;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;
import java.util.Base64;
import java.util.Objects;
import java.util.UUID;

/**
 * Single-use, session-serializable WebAuthn challenge bound to a realm (and user for registration).
 */
public final class PendingPasskeyChallenge implements Serializable {

	public static final String REGISTRATION_SESSION_ATTRIBUTE = "WARDEN_PENDING_PASSKEY_REGISTRATION";
	public static final String AUTHENTICATION_SESSION_ATTRIBUTE = "WARDEN_PENDING_PASSKEY_AUTHENTICATION";
	public static final String MFA_AUTHENTICATION_SESSION_ATTRIBUTE = "WARDEN_PENDING_MFA_WEBAUTHN";
	public static final int CHALLENGE_BYTE_LENGTH = 32;
	public static final long CHALLENGE_TTL_SECONDS = 300L;

	@Serial
	private static final long serialVersionUID = 1L;

	private final byte[] challenge;
	private final UUID realmId;
	private final UUID userId;
	private final Instant expiresAt;
	private final boolean userVerificationRequired;
	private final boolean registration;
	private boolean consumed;

	private PendingPasskeyChallenge(
			byte[] challenge,
			UUID realmId,
			UUID userId,
			Instant expiresAt,
			boolean userVerificationRequired,
			boolean registration
	) {
		Objects.requireNonNull(challenge, "challenge must not be null");
		if (challenge.length != CHALLENGE_BYTE_LENGTH) {
			throw new IllegalArgumentException(
					"challenge must be exactly " + CHALLENGE_BYTE_LENGTH + " bytes");
		}
		this.challenge = challenge.clone();
		this.realmId = Objects.requireNonNull(realmId, "realmId must not be null");
		if (registration && userId == null) {
			throw new IllegalArgumentException("userId is required for passkey registration challenges");
		}
		this.userId = userId;
		this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt must not be null");
		this.userVerificationRequired = userVerificationRequired;
		this.registration = registration;
		this.consumed = false;
	}

	public static PendingPasskeyChallenge forRegistration(
			byte[] challenge,
			UUID realmId,
			UUID userId,
			Instant now,
			boolean userVerificationRequired
	) {
		Objects.requireNonNull(now, "now must not be null");
		return new PendingPasskeyChallenge(
				challenge,
				realmId,
				userId,
				now.plusSeconds(CHALLENGE_TTL_SECONDS),
				userVerificationRequired,
				true
		);
	}

	public static PendingPasskeyChallenge forAuthentication(
			byte[] challenge,
			UUID realmId,
			UUID userId,
			Instant now,
			boolean userVerificationRequired
	) {
		Objects.requireNonNull(now, "now must not be null");
		return new PendingPasskeyChallenge(
				challenge,
				realmId,
				userId,
				now.plusSeconds(CHALLENGE_TTL_SECONDS),
				userVerificationRequired,
				false
		);
	}

	public byte[] challenge() {
		return this.challenge.clone();
	}

	public String challengeBase64Url() {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(this.challenge);
	}

	public UUID realmId() {
		return this.realmId;
	}

	public UUID userId() {
		return this.userId;
	}

	public Instant expiresAt() {
		return this.expiresAt;
	}

	public boolean userVerificationRequired() {
		return this.userVerificationRequired;
	}

	public boolean isRegistration() {
		return this.registration;
	}

	public boolean isExpired(Instant now) {
		Objects.requireNonNull(now, "now must not be null");
		return !now.isBefore(this.expiresAt);
	}

	/**
	 * Marks this challenge as consumed. Returns {@code true} only on the first invocation.
	 */
	public synchronized boolean consume() {
		if (this.consumed) {
			return false;
		}
		this.consumed = true;
		return true;
	}

	public synchronized boolean isConsumed() {
		return this.consumed;
	}

}
