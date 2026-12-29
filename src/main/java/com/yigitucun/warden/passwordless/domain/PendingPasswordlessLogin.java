package com.yigitucun.warden.passwordless.domain;

import java.io.Serializable;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

/**
 * Session state tracking an in-progress passwordless email OTP sign-in request.
 * Intentionally carries no account-existence indicator to prevent user enumeration.
 */
public record PendingPasswordlessLogin(
		UUID realmId,
		String realmName,
		String email,
		String maskedEmail,
		Instant issuedAt,
		Instant expiresAt
) implements Serializable {

	private static final long serialVersionUID = 1L;

	public static final String SESSION_ATTRIBUTE = "WARDEN_PENDING_PASSWORDLESS_LOGIN";
	public static final Duration LIFETIME = Duration.ofMinutes(15);

	public static PendingPasswordlessLogin create(
			UUID realmId,
			String realmName,
			String email,
			String maskedEmail,
			Instant now
	) {
		return new PendingPasswordlessLogin(realmId, realmName, email, maskedEmail, now, now.plus(LIFETIME));
	}

	public boolean isExpired(Instant now) {
		return this.expiresAt == null || !this.expiresAt.isAfter(now);
	}

}
