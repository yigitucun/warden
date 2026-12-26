package com.yigitucun.warden.organization.application;

import java.time.Instant;
import java.util.List;

import com.yigitucun.warden.organization.domain.OrganizationRole;
import com.yigitucun.warden.user.domain.User;

public record OrganizationMemberView(
		User user,
		Instant joinedAt,
		List<OrganizationRole> directRoles,
		List<OrganizationRole> inheritedRoles,
		List<String> effectiveRoleNames
) {

	public OrganizationMemberView {
		directRoles = directRoles == null ? List.of() : List.copyOf(directRoles);
		inheritedRoles = inheritedRoles == null ? List.of() : List.copyOf(inheritedRoles);
		effectiveRoleNames = effectiveRoleNames == null ? List.of() : List.copyOf(effectiveRoleNames);
	}

}
