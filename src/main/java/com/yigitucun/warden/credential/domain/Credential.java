package com.yigitucun.warden.credential.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

@Table("credentials")
public record Credential(
		@Id UUID id,
		UUID realmId,
		UUID userId,
		CredentialType type,
		String secretHash,
		Instant createdAt,
		Instant updatedAt
) {

	public static Credential create(UUID realmId, UUID userId, CredentialType type, String secretHash, Instant now) {
		return new Credential(null, realmId, userId, type, secretHash, now, now);
	}

	public Credential withSecretHash(String secretHash, Instant now) {
		return new Credential(this.id, this.realmId, this.userId, this.type, secretHash, this.createdAt, now);
	}

	@Override
	public String toString() {
		return "Credential[id=" + id + ", realmId=" + realmId + ", userId=" + userId + ", type=" + type
				+ ", secretHash=[REDACTED], createdAt=" + createdAt + ", updatedAt=" + updatedAt + "]";
	}

}
