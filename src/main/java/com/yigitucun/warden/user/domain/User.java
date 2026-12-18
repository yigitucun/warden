package com.yigitucun.warden.user.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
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
		Instant createdAt,
		Instant updatedAt
) {

	public static User create(
			UUID realmId,
			String username,
			String email,
			String firstName,
			String lastName,
			Instant now
	) {
		return new User(null, realmId, username, email, firstName, lastName, true, false, now, now);
	}

	public User withProfile(String email, String firstName, String lastName, boolean emailVerified, Instant now) {
		return new User(this.id, this.realmId, this.username, email, firstName, lastName, this.enabled, emailVerified, this.createdAt, now);
	}

	public User withEnabled(boolean enabled, Instant now) {
		return new User(this.id, this.realmId, this.username, this.email, this.firstName, this.lastName, enabled, this.emailVerified, this.createdAt, now);
	}

	public User withEmailVerified(boolean emailVerified, Instant now) {
		return new User(this.id, this.realmId, this.username, this.email, this.firstName, this.lastName, this.enabled, emailVerified, this.createdAt, now);
	}

}
