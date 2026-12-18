package com.yigitucun.warden.admin.web;

import java.time.Instant;
import java.util.UUID;

import com.yigitucun.warden.jwk.domain.JwkKey;

public record AdminKeyView(
		UUID id,
		String kid,
		String algorithm,
		boolean active,
		boolean revoked,
		Instant createdAt,
		Instant rotatedAt,
		Instant revokedAt
) {

	public static AdminKeyView from(JwkKey key) {
		return new AdminKeyView(
				key.id(),
				key.kid(),
				key.algorithm(),
				key.active(),
				key.isRevoked(),
				key.createdAt(),
				key.rotatedAt(),
				key.revokedAt()
		);
	}

	public Instant endedAt() {
		return this.revokedAt != null ? this.revokedAt : this.rotatedAt;
	}

}
