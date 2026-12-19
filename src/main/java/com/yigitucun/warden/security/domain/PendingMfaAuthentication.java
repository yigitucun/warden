package com.yigitucun.warden.security.domain;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public final class PendingMfaAuthentication implements Serializable {

	public static final String SESSION_ATTRIBUTE = "WARDEN_PENDING_MFA";
	public static final long CHALLENGE_TTL_SECONDS = 300L;

	@Serial
	private static final long serialVersionUID = 1L;

	private final UUID realmId;
	private final String realmName;
	private final UUID userId;
	private final String username;
	private final long expiresAtEpochSecond;

	public PendingMfaAuthentication(
			UUID realmId,
			String realmName,
			UUID userId,
			String username,
			long expiresAtEpochSecond
	) {
		this.realmId = Objects.requireNonNull(realmId, "realmId must not be null");
		this.realmName = Objects.requireNonNull(realmName, "realmName must not be null");
		this.userId = Objects.requireNonNull(userId, "userId must not be null");
		this.username = Objects.requireNonNull(username, "username must not be null");
		this.expiresAtEpochSecond = expiresAtEpochSecond;
	}

	public static PendingMfaAuthentication create(
			UUID realmId,
			String realmName,
			UUID userId,
			String username,
			Instant now
	) {
		return new PendingMfaAuthentication(
				realmId,
				realmName,
				userId,
				username,
				now.getEpochSecond() + CHALLENGE_TTL_SECONDS
		);
	}

	public UUID realmId() {
		return this.realmId;
	}

	public String realmName() {
		return this.realmName;
	}

	public UUID userId() {
		return this.userId;
	}

	public String username() {
		return this.username;
	}

	public boolean isExpired(Instant now) {
		return now.getEpochSecond() >= this.expiresAtEpochSecond;
	}

}
