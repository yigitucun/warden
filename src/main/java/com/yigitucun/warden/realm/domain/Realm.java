package com.yigitucun.warden.realm.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

@Table("realms")
public record Realm(
		@Id UUID id,
		String name,
		String displayName,
		boolean enabled,
		Instant createdAt,
		Instant updatedAt
) {

	public static Realm create(String name, String displayName, Instant now) {
		return new Realm(null, name, displayName, true, now, now);
	}

}
