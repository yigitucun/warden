package com.yigitucun.warden.user.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
import org.springframework.data.annotation.ReadOnlyProperty;
import org.springframework.data.relational.core.mapping.Table;

@Table("users")
public record User(
		@Id UUID id,
		UUID realmId,
		String username,
		String email,
		String firstName,
		String lastName,
		boolean enabled,
		boolean emailVerified,
		boolean emailMfaEnabled,
		int failedLoginAttempts,
		Instant lockedUntil,
		Instant lastFailedLoginAt,
		@ReadOnlyProperty String publicMetadata,
		@ReadOnlyProperty String privateMetadata,
		String scimExternalId,
		Instant createdAt,
		Instant updatedAt
) {

	public static final String EMPTY_METADATA_JSON = "{}";

	@PersistenceCreator
	public User {
		publicMetadata = (publicMetadata == null || publicMetadata.isBlank()) ? EMPTY_METADATA_JSON : publicMetadata;
		privateMetadata = (privateMetadata == null || privateMetadata.isBlank()) ? EMPTY_METADATA_JSON : privateMetadata;
	}

	public User(
			UUID id,
			UUID realmId,
			String username,
			String email,
			String firstName,
			String lastName,
			boolean enabled,
			boolean emailVerified,
			boolean emailMfaEnabled,
			int failedLoginAttempts,
			Instant lockedUntil,
			Instant lastFailedLoginAt,
			String publicMetadata,
			String privateMetadata,
			Instant createdAt,
			Instant updatedAt
	) {
		this(id, realmId, username, email, firstName, lastName, enabled, emailVerified, emailMfaEnabled,
				failedLoginAttempts, lockedUntil, lastFailedLoginAt, publicMetadata, privateMetadata, null,
				createdAt, updatedAt);
	}

	public User(
			UUID id,
			UUID realmId,
			String username,
			String email,
			String firstName,
			String lastName,
			boolean enabled,
			boolean emailVerified,
			boolean emailMfaEnabled,
			int failedLoginAttempts,
			Instant lockedUntil,
			Instant lastFailedLoginAt,
			Instant createdAt,
			Instant updatedAt
	) {
		this(id, realmId, username, email, firstName, lastName, enabled, emailVerified, emailMfaEnabled,
				failedLoginAttempts, lockedUntil, lastFailedLoginAt, EMPTY_METADATA_JSON, EMPTY_METADATA_JSON, null,
				createdAt, updatedAt);
	}

	public User(
			UUID id,
			UUID realmId,
			String username,
			String email,
			String firstName,
			String lastName,
			boolean enabled,
			boolean emailVerified,
			int failedLoginAttempts,
			Instant lockedUntil,
			Instant lastFailedLoginAt,
			Instant createdAt,
			Instant updatedAt
	) {
		this(id, realmId, username, email, firstName, lastName, enabled, emailVerified, false, failedLoginAttempts, lockedUntil, lastFailedLoginAt, createdAt, updatedAt);
	}

	public User(
			UUID id,
			UUID realmId,
			String username,
			String email,
			String firstName,
			String lastName,
			boolean enabled,
			boolean emailVerified,
			int failedLoginAttempts,
			Instant lockedUntil,
			Instant createdAt,
			Instant updatedAt
	) {
		this(id, realmId, username, email, firstName, lastName, enabled, emailVerified, failedLoginAttempts, lockedUntil, null, createdAt, updatedAt);
	}

	public User(
			UUID id,
			UUID realmId,
			String username,
			String email,
			String firstName,
			String lastName,
			boolean enabled,
			boolean emailVerified,
			Instant createdAt,
			Instant updatedAt
	) {
		this(id, realmId, username, email, firstName, lastName, enabled, emailVerified, 0, null, null, createdAt, updatedAt);
	}

	public static User create(
			UUID realmId,
			String username,
			String email,
			String firstName,
			String lastName,
			Instant now
	) {
		return new User(null, realmId, username, email, firstName, lastName, true, false, 0, null, null, now, now);
	}

	public static User createForScim(
			UUID realmId,
			String username,
			String email,
			String firstName,
			String lastName,
			String scimExternalId,
			boolean enabled,
			Instant now
	) {
		return new User(
				null,
				realmId,
				username,
				email,
				firstName,
				lastName,
				enabled,
				false,
				false,
				0,
				null,
				null,
				EMPTY_METADATA_JSON,
				EMPTY_METADATA_JSON,
				scimExternalId,
				now,
				now
		);
	}

	public boolean isLocked(Instant now) {
		return this.lockedUntil != null && this.lockedUntil.isAfter(now);
	}

	public boolean isLocked() {
		return isLocked(Instant.now());
	}

	public User withProfile(String email, String firstName, String lastName, boolean emailVerified, Instant now) {
		boolean effectiveEmailMfa = emailVerified && this.emailMfaEnabled;
		return new User(
				this.id,
				this.realmId,
				this.username,
				email,
				firstName,
				lastName,
				this.enabled,
				emailVerified,
				effectiveEmailMfa,
				this.failedLoginAttempts,
				this.lockedUntil,
				this.lastFailedLoginAt,
				this.publicMetadata,
				this.privateMetadata,
				this.scimExternalId,
				this.createdAt,
				now
		);
	}

	public User withScimAttributes(
			String username,
			String email,
			String firstName,
			String lastName,
			String scimExternalId,
			boolean emailVerified,
			Instant now
	) {
		boolean effectiveEmailMfa = emailVerified && this.emailMfaEnabled;
		return new User(
				this.id,
				this.realmId,
				username,
				email,
				firstName,
				lastName,
				this.enabled,
				emailVerified,
				effectiveEmailMfa,
				this.failedLoginAttempts,
				this.lockedUntil,
				this.lastFailedLoginAt,
				this.publicMetadata,
				this.privateMetadata,
				scimExternalId,
				this.createdAt,
				now
		);
	}

	public User withEnabled(boolean enabled, Instant now) {
		return new User(
				this.id,
				this.realmId,
				this.username,
				this.email,
				this.firstName,
				this.lastName,
				enabled,
				this.emailVerified,
				this.emailMfaEnabled,
				this.failedLoginAttempts,
				this.lockedUntil,
				this.lastFailedLoginAt,
				this.publicMetadata,
				this.privateMetadata,
				this.scimExternalId,
				this.createdAt,
				now
		);
	}

	public User withEmailVerified(boolean emailVerified, Instant now) {
		boolean effectiveEmailMfa = emailVerified && this.emailMfaEnabled;
		return new User(
				this.id,
				this.realmId,
				this.username,
				this.email,
				this.firstName,
				this.lastName,
				this.enabled,
				emailVerified,
				effectiveEmailMfa,
				this.failedLoginAttempts,
				this.lockedUntil,
				this.lastFailedLoginAt,
				this.publicMetadata,
				this.privateMetadata,
				this.scimExternalId,
				this.createdAt,
				now
		);
	}

	public User withEmailMfaEnabled(boolean emailMfaEnabled, Instant now) {
		return new User(
				this.id,
				this.realmId,
				this.username,
				this.email,
				this.firstName,
				this.lastName,
				this.enabled,
				this.emailVerified,
				emailMfaEnabled,
				this.failedLoginAttempts,
				this.lockedUntil,
				this.lastFailedLoginAt,
				this.publicMetadata,
				this.privateMetadata,
				this.scimExternalId,
				this.createdAt,
				now
		);
	}

	public User withLoginFailure(int failedLoginAttempts, Instant lockedUntil, Instant now) {
		return withLoginFailure(failedLoginAttempts, lockedUntil, now, now);
	}

	public User withLoginFailure(int failedLoginAttempts, Instant lockedUntil, Instant lastFailedLoginAt, Instant now) {
		return new User(
				this.id,
				this.realmId,
				this.username,
				this.email,
				this.firstName,
				this.lastName,
				this.enabled,
				this.emailVerified,
				this.emailMfaEnabled,
				failedLoginAttempts,
				lockedUntil,
				lastFailedLoginAt,
				this.publicMetadata,
				this.privateMetadata,
				this.scimExternalId,
				this.createdAt,
				now
		);
	}

	public User withLoginReset(Instant now) {
		return new User(
				this.id,
				this.realmId,
				this.username,
				this.email,
				this.firstName,
				this.lastName,
				this.enabled,
				this.emailVerified,
				this.emailMfaEnabled,
				0,
				null,
				null,
				this.publicMetadata,
				this.privateMetadata,
				this.scimExternalId,
				this.createdAt,
				now
		);
	}

	public User withMetadata(String publicMetadata, String privateMetadata, Instant now) {
		return new User(
				this.id,
				this.realmId,
				this.username,
				this.email,
				this.firstName,
				this.lastName,
				this.enabled,
				this.emailVerified,
				this.emailMfaEnabled,
				this.failedLoginAttempts,
				this.lockedUntil,
				this.lastFailedLoginAt,
				publicMetadata,
				privateMetadata,
				this.scimExternalId,
				this.createdAt,
				now
		);
	}

	@Override
	public String toString() {
		return "User[id=" + id
				+ ", realmId=" + realmId
				+ ", username=" + username
				+ ", email=" + email
				+ ", firstName=" + firstName
				+ ", lastName=" + lastName
				+ ", enabled=" + enabled
				+ ", emailVerified=" + emailVerified
				+ ", emailMfaEnabled=" + emailMfaEnabled
				+ ", failedLoginAttempts=" + failedLoginAttempts
				+ ", lockedUntil=" + lockedUntil
				+ ", lastFailedLoginAt=" + lastFailedLoginAt
				+ ", publicMetadata=" + publicMetadata
				+ ", privateMetadata=" + (EMPTY_METADATA_JSON.equals(privateMetadata) ? EMPTY_METADATA_JSON : "[REDACTED]")
				+ ", scimExternalId=" + scimExternalId
				+ ", createdAt=" + createdAt
				+ ", updatedAt=" + updatedAt
				+ "]";
	}

}
