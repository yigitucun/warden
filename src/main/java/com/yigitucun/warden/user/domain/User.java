package com.yigitucun.warden.user.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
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
		int failedLoginAttempts,
		Instant lockedUntil,
		Instant createdAt,
		Instant updatedAt
) {

	@PersistenceCreator
	public User {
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
		this(id, realmId, username, email, firstName, lastName, enabled, emailVerified, 0, null, createdAt, updatedAt);
	}

	public static User create(
			UUID realmId,
			String username,
			String email,
			String firstName,
			String lastName,
			Instant now
	) {
		return new User(null, realmId, username, email, firstName, lastName, true, false, 0, null, now, now);
	}

	public boolean isLocked(Instant now) {
		return this.lockedUntil != null && this.lockedUntil.isAfter(now);
	}

	public boolean isLocked() {
		return isLocked(Instant.now());
	}

	public User withProfile(String email, String firstName, String lastName, boolean emailVerified, Instant now) {
		return new User(
				this.id,
				this.realmId,
				this.username,
				email,
				firstName,
				lastName,
				this.enabled,
				emailVerified,
				this.failedLoginAttempts,
				this.lockedUntil,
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
				this.failedLoginAttempts,
				this.lockedUntil,
				this.createdAt,
				now
		);
	}

	public User withEmailVerified(boolean emailVerified, Instant now) {
		return new User(
				this.id,
				this.realmId,
				this.username,
				this.email,
				this.firstName,
				this.lastName,
				this.enabled,
				emailVerified,
				this.failedLoginAttempts,
				this.lockedUntil,
				this.createdAt,
				now
		);
	}

	public User withLoginFailure(int failedLoginAttempts, Instant lockedUntil, Instant now) {
		return new User(
				this.id,
				this.realmId,
				this.username,
				this.email,
				this.firstName,
				this.lastName,
				this.enabled,
				this.emailVerified,
				failedLoginAttempts,
				lockedUntil,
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
				0,
				null,
				this.createdAt,
				now
		);
	}

}
