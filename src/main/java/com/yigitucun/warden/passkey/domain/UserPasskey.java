package com.yigitucun.warden.passkey.domain;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

import org.jspecify.annotations.Nullable;

public record UserPasskey(
		UUID id,
		UUID realmId,
		UUID userId,
		byte[] credentialId,
		@Nullable byte[] publicKeyCose,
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
		Objects.requireNonNull(createdAt, "createdAt must not be null");
		if (credentialId.length == 0) {
			throw new IllegalArgumentException("credentialId must not be empty");
		}
		if (publicKeyCose != null && publicKeyCose.length == 0) {
			throw new IllegalArgumentException("publicKeyCose must not be empty");
		}
		if (signCount < 0) {
			throw new IllegalArgumentException("signCount must not be negative");
		}
		credentialId = credentialId.clone();
		publicKeyCose = publicKeyCose != null ? publicKeyCose.clone() : null;
		transports = transports == null ? List.of() : List.copyOf(transports);
	}

	@Override
	public byte[] credentialId() {
		return this.credentialId.clone();
	}

	@Override
	public @Nullable byte[] publicKeyCose() {
		return this.publicKeyCose != null ? this.publicKeyCose.clone() : null;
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
