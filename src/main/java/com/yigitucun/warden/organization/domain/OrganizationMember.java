package com.yigitucun.warden.organization.domain;

import java.time.Instant;
import java.util.UUID;

public record OrganizationMember(
		UUID realmId,
		UUID organizationId,
		UUID userId,
		Instant createdAt
) {
}
