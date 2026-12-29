package com.yigitucun.warden.session.domain;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
import org.springframework.data.relational.core.mapping.Table;

@Table("user_sessions")
public record UserSession(
		@Id UUID id,
		UUID realmId,
		UUID userId,
		String sessionId,
		String oidcSid,
		String ipAddress,
		String userAgent,
		Instant createdAt,
		Instant lastAccessedAt,
		Instant revokedAt
) {

	private static final SecureRandom SECURE_RANDOM = new SecureRandom();
	private static final int OIDC_SID_BYTES = 24;

	@PersistenceCreator
	public UserSession {
		if (oidcSid == null || oidcSid.isBlank()) {
			oidcSid = generateOidcSid();
		}
	}

	public UserSession(
			UUID id,
			UUID realmId,
			UUID userId,
			String sessionId,
			String ipAddress,
			String userAgent,
			Instant createdAt,
			Instant lastAccessedAt,
			Instant revokedAt
	) {
		this(id, realmId, userId, sessionId, generateOidcSid(), ipAddress, userAgent, createdAt, lastAccessedAt, revokedAt);
	}

	public static String generateOidcSid() {
		byte[] bytes = new byte[OIDC_SID_BYTES];
		SECURE_RANDOM.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	public static UserSession create(
			UUID realmId,
			UUID userId,
			String sessionId,
			String ipAddress,
			String userAgent,
			Instant now
	) {
		return new UserSession(null, realmId, userId, sessionId, generateOidcSid(), ipAddress, userAgent, now, now, null);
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
				this.oidcSid,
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
				this.oidcSid,
				this.ipAddress,
				this.userAgent,
				this.createdAt,
				lastAccessedAt,
				this.revokedAt
		);
	}

}
