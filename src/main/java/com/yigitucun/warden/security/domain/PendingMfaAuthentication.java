package com.yigitucun.warden.security.domain;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

import org.jspecify.annotations.Nullable;

public final class PendingMfaAuthentication implements Serializable {

	public static final String SESSION_ATTRIBUTE = "WARDEN_PENDING_MFA";
	public static final long CHALLENGE_TTL_SECONDS = 300L;

	@Serial
	private static final long serialVersionUID = 1L;

	public enum PrimaryAuthMethod {
		PASSWORD,
		EMAIL_OTP,
		MAGIC_LINK,
		PASSKEY_NON_UV,
		PASSKEY_UV,
		FEDERATED_IDP
	}

	private final UUID realmId;
	private final String realmName;
	private final UUID userId;
	private final String username;
	private final long expiresAtEpochSecond;
	private final PrimaryAuthMethod primaryAuthMethod;
	private final @Nullable String primaryCredentialId;

	public PendingMfaAuthentication(
			UUID realmId,
			String realmName,
			UUID userId,
			String username,
			long expiresAtEpochSecond
	) {
		this(realmId, realmName, userId, username, expiresAtEpochSecond, PrimaryAuthMethod.PASSWORD, null);
	}

	public PendingMfaAuthentication(
			UUID realmId,
			String realmName,
			UUID userId,
			String username,
			long expiresAtEpochSecond,
			@Nullable PrimaryAuthMethod primaryAuthMethod,
			@Nullable String primaryCredentialId
	) {
		this.realmId = Objects.requireNonNull(realmId, "realmId must not be null");
		this.realmName = Objects.requireNonNull(realmName, "realmName must not be null");
		this.userId = Objects.requireNonNull(userId, "userId must not be null");
		this.username = Objects.requireNonNull(username, "username must not be null");
		this.expiresAtEpochSecond = expiresAtEpochSecond;
		this.primaryAuthMethod = primaryAuthMethod != null ? primaryAuthMethod : PrimaryAuthMethod.PASSWORD;
		this.primaryCredentialId = (primaryCredentialId != null && !primaryCredentialId.isBlank())
				? primaryCredentialId
				: null;
	}

	public static PendingMfaAuthentication create(
			UUID realmId,
			String realmName,
			UUID userId,
			String username,
			Instant now
	) {
		return create(realmId, realmName, userId, username, now, PrimaryAuthMethod.PASSWORD, null);
	}

	public static PendingMfaAuthentication create(
			UUID realmId,
			String realmName,
			UUID userId,
			String username,
			Instant now,
			@Nullable PrimaryAuthMethod primaryAuthMethod,
			@Nullable String primaryCredentialId
	) {
		return new PendingMfaAuthentication(
				realmId,
				realmName,
				userId,
				username,
				now.getEpochSecond() + CHALLENGE_TTL_SECONDS,
				primaryAuthMethod,
				primaryCredentialId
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

	public PrimaryAuthMethod primaryAuthMethod() {
		return this.primaryAuthMethod != null ? this.primaryAuthMethod : PrimaryAuthMethod.PASSWORD;
	}

	public @Nullable String primaryCredentialId() {
		return this.primaryCredentialId;
	}

	public boolean isEmailFactorAllowed() {
		PrimaryAuthMethod method = primaryAuthMethod();
		return method != PrimaryAuthMethod.EMAIL_OTP && method != PrimaryAuthMethod.MAGIC_LINK;
	}

	public boolean isPasskeyPrimaryWithoutUv() {
		return primaryAuthMethod() == PrimaryAuthMethod.PASSKEY_NON_UV;
	}

	public boolean isExpired(Instant now) {
		return now.getEpochSecond() >= this.expiresAtEpochSecond;
	}

}
