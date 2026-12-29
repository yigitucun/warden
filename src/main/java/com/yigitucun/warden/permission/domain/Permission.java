package com.yigitucun.warden.permission.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

@Table("permissions")
public record Permission(
		@Id UUID id,
		UUID realmId,
		String name,
		String description,
		Instant createdAt,
		Instant updatedAt
) {

	public static Permission create(UUID realmId, String name, String description, Instant now) {
		return new Permission(null, realmId, name, description, now, now);
	}

	public Permission withDescription(String description, Instant now) {
		return new Permission(this.id, this.realmId, this.name, description, this.createdAt, now);
	}

}
