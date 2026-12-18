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

	public static final String MASTER_NAME = "master";

	public static Realm create(String name, String displayName, Instant now) {
		return new Realm(null, name, displayName, true, now, now);
	}

	public boolean isMaster() {
		return MASTER_NAME.equals(this.name);
	}

	public Realm withDisplayName(String displayName, Instant now) {
		return new Realm(this.id, this.name, displayName, this.enabled, this.createdAt, now);
	}

	public Realm withEnabled(boolean enabled, Instant now) {
		return new Realm(this.id, this.name, this.displayName, enabled, this.createdAt, now);
	}

}
