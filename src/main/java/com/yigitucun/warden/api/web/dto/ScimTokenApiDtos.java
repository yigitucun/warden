package com.yigitucun.warden.api.web.dto;

import java.time.Instant;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.scim.domain.ScimToken;
import org.jspecify.annotations.Nullable;

public final class ScimTokenApiDtos {

	private ScimTokenApiDtos() {
	}

	public record CreateScimTokenRequest(
			String name,
			@Nullable UUID organizationId,
			@Nullable Instant expiresAt,
			@Nullable Integer expiresInDays
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ScimTokenResponse(
			UUID id,
			String name,
			@Nullable UUID organizationId,
			@Nullable String organizationName,
			String tokenPrefix,
			String status,
			boolean enabled,
			@Nullable Instant expiresAt,
			@Nullable Instant lastUsedAt,
			@Nullable String createdBy,
			Instant createdAt,
			@Nullable Instant revokedAt
	) {

		public static ScimTokenResponse from(ScimToken token, @Nullable String organizationName, Instant now) {
			return new ScimTokenResponse(
					token.id(),
					token.name(),
					token.organizationId(),
					organizationName,
					token.tokenPrefix(),
					token.status(now),
					token.enabled(),
					token.expiresAt(),
					token.lastUsedAt(),
					token.createdBy(),
					token.createdAt(),
					token.revokedAt()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ScimTokenCreatedResponse(
			UUID id,
			String name,
			@Nullable UUID organizationId,
			@Nullable String organizationName,
			String tokenPrefix,
			String status,
			boolean enabled,
			String token,
			@Nullable Instant expiresAt,
			@Nullable Instant lastUsedAt,
			@Nullable String createdBy,
			Instant createdAt,
			@Nullable Instant revokedAt
	) {

		public static ScimTokenCreatedResponse from(
				ScimToken token,
				@Nullable String organizationName,
				String rawToken,
				Instant now
		) {
			return new ScimTokenCreatedResponse(
					token.id(),
					token.name(),
					token.organizationId(),
					organizationName,
					token.tokenPrefix(),
					token.status(now),
					token.enabled(),
					rawToken,
					token.expiresAt(),
					token.lastUsedAt(),
					token.createdBy(),
					token.createdAt(),
					token.revokedAt()
			);
		}

		@Override
		public String toString() {
			return "ScimTokenCreatedResponse[id=" + id
					+ ", name=" + name
					+ ", organizationId=" + organizationId
					+ ", tokenPrefix=" + tokenPrefix
					+ ", status=" + status
					+ ", token=[REDACTED]]";
		}

	}

}
