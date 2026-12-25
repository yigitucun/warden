package com.yigitucun.warden.resourceserver.domain;

import java.time.Instant;
import java.util.UUID;

import org.jspecify.annotations.Nullable;
import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
import org.springframework.data.relational.core.mapping.Table;

@Table("oauth2_resource_server_scopes")
public record ResourceServerScope(
		@Id UUID id,
		UUID realmId,
		UUID resourceServerId,
		String name,
		@Nullable String description,
		Instant createdAt
) {

	public static final int MAX_NAME_LENGTH = 128;
	public static final int MAX_DESCRIPTION_LENGTH = 255;

	@PersistenceCreator
	public ResourceServerScope {
	}

	public static ResourceServerScope create(
			UUID realmId,
			UUID resourceServerId,
			String name,
			@Nullable String description,
			Instant now
	) {
		return new ResourceServerScope(null, realmId, resourceServerId, name, description, now);
	}

}
