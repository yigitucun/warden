package com.yigitucun.warden.organization.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
import org.springframework.data.relational.core.mapping.Table;

@Table("organization_roles")
public record OrganizationRole(
		@Id UUID id,
		UUID realmId,
		UUID organizationId,
		String name,
		String description,
		Instant createdAt,
		Instant updatedAt
) {

	public static final int MAX_NAME_LENGTH = 64;
	public static final int MAX_DESCRIPTION_LENGTH = 255;

	@PersistenceCreator
	public OrganizationRole {
	}

	public static OrganizationRole create(
			UUID realmId,
			UUID organizationId,
			String name,
			String description,
			Instant now
	) {
		return new OrganizationRole(null, realmId, organizationId, name, description, now, now);
	}

	public OrganizationRole withDetails(String name, String description, Instant now) {
		return new OrganizationRole(
				this.id,
				this.realmId,
				this.organizationId,
				name,
				description,
				this.createdAt,
				now
		);
	}

}
