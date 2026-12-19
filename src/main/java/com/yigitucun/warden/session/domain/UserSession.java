package com.yigitucun.warden.session.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

@Table("user_sessions")
public record UserSession(
		@Id UUID id,
		UUID realmId,
		UUID userId,
		String sessionId,
		String ipAddress,
		String userAgent,
		Instant createdAt,
		Instant lastAccessedAt,
		Instant revokedAt
) {

	public static UserSession create(
			UUID realmId,
			UUID userId,
			String sessionId,
			String ipAddress,
			String userAgent,
			Instant now
	) {
		return new UserSession(null, realmId, userId, sessionId, ipAddress, userAgent, now, now, null);
	}

	public boolean isRevoked() {
		return this.revokedAt != null;
	}

	public UserSession withRevoked(Instant revokedAt) {
		return new UserSession(
				this.id,
				this.realmId,
				this.userId,
				this.sessionId,
				this.ipAddress,
				this.userAgent,
				this.createdAt,
				this.lastAccessedAt,
				revokedAt
		);
	}

	public UserSession withLastAccessedAt(Instant lastAccessedAt) {
		return new UserSession(
				this.id,
				this.realmId,
				this.userId,
				this.sessionId,
				this.ipAddress,
				this.userAgent,
				this.createdAt,
				lastAccessedAt,
				this.revokedAt
		);
	}

}
