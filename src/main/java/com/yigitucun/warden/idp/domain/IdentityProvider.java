package com.yigitucun.warden.idp.domain;

import java.time.Instant;
import java.util.UUID;

public record IdentityProvider(
		UUID id,
		UUID realmId,
		IdentityProviderType providerType,
		String alias,
		String displayName,
		boolean enabled,
		String clientId,
		String encryptedClientSecret,
		String scopes,
		boolean autoCreateUsers,
		Instant createdAt,
		Instant updatedAt
) {

	public boolean hasClientSecret() {
		return this.encryptedClientSecret != null && !this.encryptedClientSecret.isBlank();
	}

	public IdentityProvider withEnabled(boolean nextEnabled, Instant now) {
		return new IdentityProvider(
				this.id,
				this.realmId,
				this.providerType,
				this.alias,
				this.displayName,
				nextEnabled,
				this.clientId,
				this.encryptedClientSecret,
				this.scopes,
				this.autoCreateUsers,
				this.createdAt,
				now
		);
	}

	@Override
	public String toString() {
		return "IdentityProvider["
				+ "id=" + this.id
				+ ", realmId=" + this.realmId
				+ ", providerType=" + this.providerType
				+ ", alias=" + this.alias
				+ ", displayName=" + this.displayName
				+ ", enabled=" + this.enabled
				+ ", clientId=" + this.clientId
				+ ", encryptedClientSecret=[REDACTED]"
				+ ", scopes=" + this.scopes
				+ ", autoCreateUsers=" + this.autoCreateUsers
				+ ", createdAt=" + this.createdAt
				+ ", updatedAt=" + this.updatedAt
				+ ']';
	}

}
