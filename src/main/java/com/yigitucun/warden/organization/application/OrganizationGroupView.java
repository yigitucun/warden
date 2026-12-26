package com.yigitucun.warden.organization.application;

import java.time.Instant;
import java.util.List;

import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.organization.domain.OrganizationRole;

public record OrganizationGroupView(
		Group group,
		Instant linkedAt,
		long memberCount,
		List<OrganizationRole> orgRoles
) {

	public OrganizationGroupView {
		orgRoles = orgRoles == null ? List.of() : List.copyOf(orgRoles);
	}

}
