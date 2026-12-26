package com.yigitucun.warden.organization.application;

import java.time.Instant;
import java.util.UUID;

import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy;

public record OrganizationSummary(
		UUID id,
		String publicId,
		UUID realmId,
		String name,
		String displayName,
		String logoUrl,
		String primaryColor,
		String pageBackgroundColor,
		ThirdPartyAccessPolicy thirdPartyAccessPolicy,
		boolean perAppAccessEnabled,
		long memberCount,
		long groupCount,
		long roleCount,
		long domainCount,
		Instant createdAt,
		Instant updatedAt
) {
}
