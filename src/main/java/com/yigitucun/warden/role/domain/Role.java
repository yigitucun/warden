package com.yigitucun.warden.role.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

@Table("roles")
public record Role(
		@Id UUID id,
		UUID realmId,
		String name,
		String description,
		Instant createdAt
) {

	public static final String ADMIN_ROLE_NAME = "ADMIN";

	public static Role create(UUID realmId, String name, String description, Instant now) {
		return new Role(null, realmId, name, description, now);
	}

	public Role withDescription(String description) {
		return new Role(this.id, this.realmId, this.name, description, this.createdAt);
	}

}
