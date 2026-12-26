package com.yigitucun.warden.organization.application;

import com.yigitucun.warden.organization.domain.OrganizationRole;

public record OrganizationRoleSummary(
		OrganizationRole role,
		long memberCount,
		long groupCount
) {
}
