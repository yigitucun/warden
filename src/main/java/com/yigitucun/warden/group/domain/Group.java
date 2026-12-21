package com.yigitucun.warden.group.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

@Table("groups")
public record Group(
		@Id UUID id,
		UUID realmId,
		String name,
		String description,
		Instant createdAt,
		Instant updatedAt
) {

	public static Group create(UUID realmId, String name, String description, Instant now) {
		return new Group(null, realmId, name, description, now, now);
	}

	public Group withDetails(String name, String description, Instant now) {
		return new Group(this.id, this.realmId, name, description, this.createdAt, now);
	}

}
