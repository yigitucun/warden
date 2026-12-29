package com.yigitucun.warden.api.web.dto;

import java.time.Instant;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.jwk.domain.JwkKey;

public final class KeyApiDtos {

	private KeyApiDtos() {
	}

	public record RotateKeyRequest(String algorithm) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record KeyResponse(
			UUID id,
			String kid,
			String algorithm,
			String status,
			boolean active,
			boolean revoked,
			String publicJwk,
			Instant createdAt,
			Instant rotatedAt,
			Instant revokedAt
	) {

		public static KeyResponse from(JwkKey key) {
			String status;
			if (key.isRevoked()) {
				status = "REVOKED";
			}
			else if (key.active()) {
				status = "ACTIVE";
			}
			else {
				status = "PASSIVE";
			}
			return new KeyResponse(
					key.id(),
					key.kid(),
					key.algorithm(),
					status,
					key.active(),
					key.isRevoked(),
					key.publicJwk(),
					key.createdAt(),
					key.rotatedAt(),
					key.revokedAt()
			);
		}

	}

}
