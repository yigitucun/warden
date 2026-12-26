package com.yigitucun.warden.organization.domain;

import java.time.Instant;
import java.util.UUID;

public record OrganizationApplication(
		UUID realmId,
		UUID organizationId,
		UUID registeredClientId,
		Instant createdAt
) {
}
