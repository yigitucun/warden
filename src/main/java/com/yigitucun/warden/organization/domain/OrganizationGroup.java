package com.yigitucun.warden.organization.domain;

import java.time.Instant;
import java.util.UUID;

public record OrganizationGroup(
		UUID realmId,
		UUID organizationId,
		UUID groupId,
		Instant createdAt
) {
}
