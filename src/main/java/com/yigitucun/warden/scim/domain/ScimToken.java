package com.yigitucun.warden.scim.domain;

import java.time.Instant;
import java.util.UUID;

import org.jspecify.annotations.Nullable;

/**
 * Immutable metadata record for a persisted SCIM 2.0 bearer token.
 * Never holds the raw bearer token; only the visible {@code tokenPrefix} and SHA-256 {@code tokenHash}.
 */
public record ScimToken(
		UUID id,
		UUID realmId,
		@Nullable UUID organizationId,
		String name,
		String tokenPrefix,
		String tokenHash,
		boolean enabled,
		@Nullable Instant expiresAt,
		@Nullable Instant lastUsedAt,
		@Nullable String createdBy,
		Instant createdAt,
		@Nullable Instant revokedAt
) {

	public static final int MAX_NAME_LENGTH = 120;
	public static final int MAX_PREFIX_LENGTH = 24;

	public boolean isRevoked() {
		return this.revokedAt != null;
	}

	public boolean isExpired(Instant now) {
		return this.expiresAt != null && !this.expiresAt.isAfter(now);
	}

	public boolean isActive(Instant now) {
		return this.enabled && !isRevoked() && !isExpired(now);
	}

	public boolean isOrganizationScoped() {
		return this.organizationId != null;
	}

	public String status(Instant now) {
		if (isRevoked() || !this.enabled) {
			return "REVOKED";
		}
		if (isExpired(now)) {
			return "EXPIRED";
		}
		return "ACTIVE";
	}

	@Override
	public String toString() {
		return "ScimToken[id=" + id
				+ ", realmId=" + realmId
				+ ", organizationId=" + organizationId
				+ ", name=" + name
				+ ", tokenPrefix=" + tokenPrefix
				+ ", tokenHash=[REDACTED]"
				+ ", enabled=" + enabled
				+ ", expiresAt=" + expiresAt
				+ ", lastUsedAt=" + lastUsedAt
				+ ", createdBy=" + createdBy
				+ ", createdAt=" + createdAt
				+ ", revokedAt=" + revokedAt
				+ "]";
	}

}
