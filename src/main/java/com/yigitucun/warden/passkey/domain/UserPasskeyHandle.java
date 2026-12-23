package com.yigitucun.warden.passkey.domain;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public record UserPasskeyHandle(
		UUID realmId,
		UUID userId,
		byte[] userHandle,
		Instant createdAt
) {

	public static final int HANDLE_BYTE_LENGTH = 32;

	public UserPasskeyHandle {
		Objects.requireNonNull(realmId, "realmId must not be null");
		Objects.requireNonNull(userId, "userId must not be null");
		Objects.requireNonNull(userHandle, "userHandle must not be null");
		Objects.requireNonNull(createdAt, "createdAt must not be null");
		if (userHandle.length != HANDLE_BYTE_LENGTH) {
			throw new IllegalArgumentException("userHandle must be exactly " + HANDLE_BYTE_LENGTH + " bytes");
		}
		userHandle = userHandle.clone();
	}

	@Override
	public byte[] userHandle() {
		return this.userHandle.clone();
	}

}
