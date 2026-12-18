package com.yigitucun.warden.jwk.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

@Table("jwk_keys")
public record JwkKey(
		@Id UUID id,
		UUID realmId,
		String kid,
		String algorithm,
		String publicJwk,
		String encryptedPrivateJwk,
		boolean active,
		Instant createdAt,
		Instant rotatedAt,
		Instant revokedAt
) {

	public static final String ALGORITHM_RS256 = "RS256";

	public static JwkKey create(
			UUID realmId,
			String kid,
			String algorithm,
			String publicJwk,
			String encryptedPrivateJwk,
			Instant now
	) {
		return new JwkKey(
				null,
				realmId,
				kid,
				algorithm,
				publicJwk,
				encryptedPrivateJwk,
				true,
				now,
				null,
				null
		);
	}

	public boolean isRevoked() {
		return this.revokedAt != null;
	}

	public boolean isPassive() {
		return !this.active && !isRevoked();
	}

	public JwkKey deactivate(Instant rotatedAt) {
		return new JwkKey(
				this.id,
				this.realmId,
				this.kid,
				this.algorithm,
				this.publicJwk,
				this.encryptedPrivateJwk,
				false,
				this.createdAt,
				rotatedAt,
				this.revokedAt
		);
	}

	public JwkKey revoke(Instant revokedAt) {
		return new JwkKey(
				this.id,
				this.realmId,
				this.kid,
				this.algorithm,
				this.publicJwk,
				this.encryptedPrivateJwk,
				false,
				this.createdAt,
				this.rotatedAt != null ? this.rotatedAt : revokedAt,
				revokedAt
		);
	}

	@Override
	public String toString() {
		return "JwkKey[id=" + id
				+ ", realmId=" + realmId
				+ ", kid=" + kid
				+ ", algorithm=" + algorithm
				+ ", active=" + active
				+ ", encryptedPrivateJwk=" + (encryptedPrivateJwk != null ? "[REDACTED]" : "null")
				+ ", createdAt=" + createdAt
				+ ", rotatedAt=" + rotatedAt
				+ ", revokedAt=" + revokedAt
				+ "]";
	}

}
