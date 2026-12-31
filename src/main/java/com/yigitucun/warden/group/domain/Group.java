package com.yigitucun.warden.group.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
import org.springframework.data.relational.core.mapping.Table;

@Table("groups")
public record Group(
		@Id UUID id,
		UUID realmId,
		String name,
		String description,
		String scimExternalId,
		Instant createdAt,
		Instant updatedAt
) {

	@PersistenceCreator
	public Group {
	}

	public Group(
			UUID id,
			UUID realmId,
			String name,
			String description,
			Instant createdAt,
			Instant updatedAt
	) {
		this(id, realmId, name, description, null, createdAt, updatedAt);
	}

	public static Group create(UUID realmId, String name, String description, Instant now) {
		return new Group(null, realmId, name, description, null, now, now);
	}

	public static Group createForScim(UUID realmId, String name, String scimExternalId, Instant now) {
		return new Group(null, realmId, name, null, scimExternalId, now, now);
	}

	public Group withDetails(String name, String description, Instant now) {
		return new Group(this.id, this.realmId, name, description, this.scimExternalId, this.createdAt, now);
	}

	public Group withScimAttributes(String name, String scimExternalId, Instant now) {
		return new Group(this.id, this.realmId, name, this.description, scimExternalId, this.createdAt, now);
	}

}
