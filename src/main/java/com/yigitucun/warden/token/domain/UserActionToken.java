package com.yigitucun.warden.token.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

@Table("user_action_tokens")
public record UserActionToken(
		@Id UUID id,
		UUID realmId,
		UUID userId,
		ActionTokenType tokenType,
		String tokenHash,
		Instant expiresAt,
		Instant usedAt,
		Instant createdAt
) {

	public static UserActionToken create(
			UUID realmId,
			UUID userId,
			ActionTokenType tokenType,
			String tokenHash,
			Instant expiresAt,
			Instant createdAt
	) {
		return new UserActionToken(null, realmId, userId, tokenType, tokenHash, expiresAt, null, createdAt);
	}

	public boolean isUsed() {
		return this.usedAt != null;
	}

	public boolean isExpired(Instant now) {
		return !this.expiresAt.isAfter(now);
	}

	public UserActionToken withUsedAt(Instant usedAt) {
		return new UserActionToken(
				this.id,
				this.realmId,
				this.userId,
				this.tokenType,
				this.tokenHash,
				this.expiresAt,
				usedAt,
				this.createdAt
		);
	}

	@Override
	public String toString() {
		return "UserActionToken[id=" + this.id
				+ ", realmId=" + this.realmId
				+ ", userId=" + this.userId
				+ ", tokenType=" + this.tokenType
				+ ", tokenHash=[REDACTED]"
				+ ", expiresAt=" + this.expiresAt
				+ ", usedAt=" + this.usedAt
				+ ", createdAt=" + this.createdAt
				+ "]";
	}

}
