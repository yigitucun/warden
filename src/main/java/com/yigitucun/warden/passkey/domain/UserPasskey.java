package com.yigitucun.warden.passkey.domain;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

public record UserPasskey(
		UUID id,
		UUID realmId,
		UUID userId,
		byte[] credentialId,
		byte[] publicKeyCose,
		long signCount,
		UUID aaguid,
		List<String> transports,
		boolean backupEligible,
		boolean backupState,
		boolean uvInitialized,
		String label,
		Instant createdAt,
		Instant lastUsedAt
) {

	public UserPasskey {
		Objects.requireNonNull(realmId, "realmId must not be null");
		Objects.requireNonNull(userId, "userId must not be null");
		Objects.requireNonNull(credentialId, "credentialId must not be null");
		Objects.requireNonNull(publicKeyCose, "publicKeyCose must not be null");
		Objects.requireNonNull(createdAt, "createdAt must not be null");
		if (credentialId.length == 0) {
			throw new IllegalArgumentException("credentialId must not be empty");
		}
		if (publicKeyCose.length == 0) {
			throw new IllegalArgumentException("publicKeyCose must not be empty");
		}
		if (signCount < 0) {
			throw new IllegalArgumentException("signCount must not be negative");
		}
		credentialId = credentialId.clone();
		publicKeyCose = publicKeyCose.clone();
		transports = transports == null ? List.of() : List.copyOf(transports);
	}

	@Override
	public byte[] credentialId() {
		return this.credentialId.clone();
	}

	@Override
	public byte[] publicKeyCose() {
		return this.publicKeyCose.clone();
	}

	public UserPasskey withUsage(long newSignCount, boolean newBackupState, boolean newUvInitialized, Instant usedAt) {
		return new UserPasskey(
				this.id,
				this.realmId,
				this.userId,
				this.credentialId,
				this.publicKeyCose,
				newSignCount,
				this.aaguid,
				this.transports,
				this.backupEligible,
				newBackupState,
				newUvInitialized,
				this.label,
				this.createdAt,
				usedAt
		);
	}

}
