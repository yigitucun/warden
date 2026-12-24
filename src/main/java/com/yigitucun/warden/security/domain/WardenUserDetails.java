package com.yigitucun.warden.security.domain;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Objects;
import java.util.UUID;

import org.jspecify.annotations.Nullable;
import org.springframework.security.core.CredentialsContainer;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

public class WardenUserDetails implements UserDetails, CredentialsContainer, Serializable {

	@Serial
	private static final long serialVersionUID = 1L;

	private final UUID realmId;
	private final UUID userId;
	private final String username;
	private String passwordHash;
	private final boolean enabled;
	private final boolean accountNonLocked;
	private final boolean emailVerificationPending;
	private final @Nullable Boolean mfaEnabled;
	private final int failedLoginAttempts;
	private final @Nullable Instant lockedUntil;
	private final ArrayList<SimpleGrantedAuthority> authorities;

	public WardenUserDetails(
			UUID realmId,
			UUID userId,
			String username,
			String passwordHash,
			boolean enabled,
			Collection<String> roles
	) {
		this(realmId, userId, username, passwordHash, enabled, true, roles);
	}

	public WardenUserDetails(
			UUID realmId,
			UUID userId,
			String username,
			String passwordHash,
			boolean enabled,
			boolean accountNonLocked,
			Collection<String> roles
	) {
		this(realmId, userId, username, passwordHash, enabled, accountNonLocked, false, roles);
	}

	public WardenUserDetails(
			UUID realmId,
			UUID userId,
			String username,
			String passwordHash,
			boolean enabled,
			boolean accountNonLocked,
			boolean emailVerificationPending,
			Collection<String> roles
	) {
		this(
				realmId,
				userId,
				username,
				passwordHash,
				enabled,
				accountNonLocked,
				emailVerificationPending,
				null,
				0,
				null,
				roles
		);
	}

	public WardenUserDetails(
			UUID realmId,
			UUID userId,
			String username,
			String passwordHash,
			boolean enabled,
			boolean accountNonLocked,
			boolean emailVerificationPending,
			@Nullable Boolean mfaEnabled,
			int failedLoginAttempts,
			@Nullable Instant lockedUntil,
			Collection<String> roles
	) {
		this.realmId = Objects.requireNonNull(realmId, "realmId must not be null");
		this.userId = Objects.requireNonNull(userId, "userId must not be null");
		this.username = Objects.requireNonNull(username, "username must not be null");
		this.passwordHash = passwordHash;
		this.enabled = enabled;
		this.accountNonLocked = accountNonLocked;
		this.emailVerificationPending = emailVerificationPending;
		this.mfaEnabled = mfaEnabled;
		this.failedLoginAttempts = Math.max(0, failedLoginAttempts);
		this.lockedUntil = lockedUntil;
		this.authorities = new ArrayList<>();
		if (roles != null) {
			for (String role : roles) {
				if (role != null && !role.isBlank()) {
					String authority = role.startsWith("ROLE_") ? role : "ROLE_" + role;
					this.authorities.add(new SimpleGrantedAuthority(authority));
				}
			}
		}
	}

	public UUID getRealmId() {
		return this.realmId;
	}

	public UUID getUserId() {
		return this.userId;
	}

	@Override
	public Collection<? extends GrantedAuthority> getAuthorities() {
		return Collections.unmodifiableList(this.authorities);
	}

	@Override
	public String getPassword() {
		return this.passwordHash;
	}

	@Override
	public String getUsername() {
		return this.username;
	}

	@Override
	public boolean isEnabled() {
		return this.enabled;
	}

	@Override
	public boolean isAccountNonLocked() {
		return this.accountNonLocked;
	}

	public boolean isEmailVerificationPending() {
		return this.emailVerificationPending;
	}

	public @Nullable Boolean getMfaEnabled() {
		return this.mfaEnabled;
	}

	public int getFailedLoginAttempts() {
		return this.failedLoginAttempts;
	}

	public @Nullable Instant getLockedUntil() {
		return this.lockedUntil;
	}

	public boolean hasFailedLoginState() {
		return this.failedLoginAttempts > 0 || this.lockedUntil != null;
	}

	@Override
	public void eraseCredentials() {
		this.passwordHash = null;
	}

	@Override
	public boolean equals(Object o) {
		if (this == o) {
			return true;
		}
		if (!(o instanceof WardenUserDetails that)) {
			return false;
		}
		return Objects.equals(this.realmId, that.realmId)
				&& Objects.equals(this.userId, that.userId);
	}

	@Override
	public int hashCode() {
		return Objects.hash(this.realmId, this.userId);
	}

	@Override
	public String toString() {
		return "WardenUserDetails[realmId=" + this.realmId
				+ ", userId=" + this.userId
				+ ", username=" + this.username
				+ ", enabled=" + this.enabled
				+ ", authorities=" + this.authorities
				+ "]";
	}

}
