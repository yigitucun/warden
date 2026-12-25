package com.yigitucun.warden.resourceserver.domain;

import java.time.Instant;
import java.util.UUID;

import org.jspecify.annotations.Nullable;
import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
import org.springframework.data.relational.core.mapping.Table;

@Table("oauth2_resource_servers")
public record ResourceServer(
		@Id UUID id,
		UUID realmId,
		String identifier,
		String name,
		@Nullable String description,
		@Nullable Integer accessTokenTtlSeconds,
		boolean enabled,
		Instant createdAt,
		Instant updatedAt
) {

	public static final int MAX_IDENTIFIER_LENGTH = 255;
	public static final int MAX_NAME_LENGTH = 120;
	public static final int MAX_DESCRIPTION_LENGTH = 255;

	@PersistenceCreator
	public ResourceServer {
	}

	public static ResourceServer create(
			UUID realmId,
			String identifier,
			String name,
			@Nullable String description,
			@Nullable Integer accessTokenTtlSeconds,
			boolean enabled,
			Instant now
	) {
		return new ResourceServer(null, realmId, identifier, name, description, accessTokenTtlSeconds, enabled, now, now);
	}

	public ResourceServer withUpdated(
			String name,
			@Nullable String description,
			@Nullable Integer accessTokenTtlSeconds,
			boolean enabled,
			Instant now
	) {
		return new ResourceServer(
				this.id,
				this.realmId,
				this.identifier,
				name,
				description,
				accessTokenTtlSeconds,
				enabled,
				this.createdAt,
				now
		);
	}

	public ResourceServer withEnabled(boolean enabled, Instant now) {
		return new ResourceServer(
				this.id,
				this.realmId,
				this.identifier,
				this.name,
				this.description,
				this.accessTokenTtlSeconds,
				enabled,
				this.createdAt,
				now
		);
	}

}
