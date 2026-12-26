package com.yigitucun.warden.organization.domain;

import java.time.Instant;
import java.util.UUID;

public record OrganizationMetadataEntry(
		UUID organizationId,
		UUID realmId,
		String metaKey,
		String metaValue,
		Instant updatedAt
) {
}
